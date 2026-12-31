package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ilunesec/ilune/internal/access"
	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/dexadmin"
	"github.com/ilunesec/ilune/internal/ingest"
	"github.com/ilunesec/ilune/internal/signin"
	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/sdk"
)

// handlers implements the generated API interface.
type handlers struct {
	access        *access.Service
	ingest        *ingest.Service
	database      Database
	connectors    func(id string) (sdk.Metadata, bool)
	connectorList []sdk.Metadata
	logger        *slog.Logger
	// Proxies that are allowed to give the caller's address.
	trustedProxies []netip.Prefix
	// signIn is nil if Dex is not configured.
	signIn *signin.Service
	// requireTOTP is shown with the sign-in providers.
	requireTOTP bool
	// Cache of provider names for /me.
	signInNames signInNames
	// The operation for each route, used by authorise.
	operations map[string]operation
	// Build details for GET /health.
	build *apiserver.BuildHealth
}

var _ apiserver.StrictServerInterface = (*handlers)(nil)

type principalKey struct{}

func principalFrom(ctx context.Context) access.Principal {
	p, _ := ctx.Value(principalKey{}).(access.Principal)
	return p
}

// badRequestError is for invalid input. Its message and fields are safe to
// return.
type badRequestError struct {
	message string
	fields  []apiserver.FieldError
}

// problemFields is nil for a refusal about no field, so the response leaves it
// out.
func (e badRequestError) problemFields() *[]apiserver.FieldError {
	if len(e.fields) == 0 {
		return nil
	}
	return &e.fields
}

// refusedFields refuses the fields of a form. The message is all their details.
func refusedFields(fields ...apiserver.FieldError) badRequestError {
	details := make([]string, len(fields))
	for i, field := range fields {
		details[i] = field.Detail
	}
	return badRequestError{message: strings.Join(details, "; "), fields: fields}
}

func (e badRequestError) Error() string { return e.message }

// authenticate checks the bearer token of every API request except the API
// contract, and limits the body size.
func (h *handlers) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		ctx, limit, upload := bounds(r)
		principal, err := h.access.Authenticate(ctx, r.Header.Get("Authorization"))
		if err != nil {
			// The caller is only told that the token was refused. If recording
			// the refusal failed, that is logged. A request that hit its time
			// limit is answered as busy, and writeError logs it.
			busy := overRequestLimit(err) && !errors.Is(err, access.ErrUnauthenticated)
			if err.Error() != access.ErrUnauthenticated.Error() && !busy {
				h.logger.Error("authenticate a request", "error", err)
			}
			h.writeError(w, r, err)
			return
		}
		if upload {
			if err := extendDeadlines(w); err != nil {
				h.writeError(w, r, err)
				return
			}
			ctx = withReadDeadline(ctx, w)
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		ctx = context.WithValue(ctx, principalKey{}, principal)
		ctx = context.WithValue(ctx, clientKey{}, clientOf(r, h.trustedProxies))
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type operation struct {
	name string
	// role is the lowest role allowed. RoleNone allows any signed-in caller,
	// even a pending person.
	role access.Role
}

// authorise refuses callers that are not allowed to call the operation. It runs
// before any parameter or body is read, so a refusal does not depend on the
// request being valid. Refusals are recorded in the audit log, and a failure to
// record one is logged.
func (h *handlers) authorise(router *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := principalFrom(r.Context())
		_, pattern := router.Handler(r)
		op, known := h.operations[pattern]
		if permitted(p, op, known) {
			router.ServeHTTP(w, r)
			return
		}
		target := op.name
		if !known {
			target = cmp.Or(pattern, "unknown route")
		}
		h.writeError(w, r, h.refuse(r.Context(), p, target))
	})
}

// A scanner token can only call GetMe, ListSources, UploadScan and Ping. Its
// role is checked too.
var scannerTokenOperations = map[string]bool{
	"GetMe": true, "ListSources": true, "UploadScan": true, "Ping": true,
}

// Only a signed-in person may call these. A token that could create tokens
// would survive being revoked. The others change the person's own account.
var peopleOnlyOperations = map[string]bool{
	"CreateToken": true, "AddScanner": true, "ReplaceScannerToken": true,
	"RenameMe": true, "ChangeMyPassword": true, "ResetMyMfa": true,
}

// permitted reports whether the caller may call the operation:
//
//   - their role is high enough
//   - a scanner token may only call scannerTokenOperations
//   - peopleOnlyOperations need a person, not a token
//
// Only administrators may call a route that is not in the API contract. They
// get a 404 or 405.
func permitted(p access.Principal, op operation, known bool) bool {
	if !known {
		return p.Role == access.RoleAdministrator
	}
	if p.Scope == access.ScopeScanner && !scannerTokenOperations[op.name] {
		return false
	}
	if p.Kind != access.KindUser && peopleOnlyOperations[op.name] {
		return false
	}
	return p.Role.AtLeast(op.role)
}

// The x-ilune-role for operations that any signed-in caller may use.
const roleSignedIn = "signed-in"

func operationOf(node yaml.Node) (operation, error) {
	var entry struct {
		OperationID string `yaml:"operationId"`
		Role        string `yaml:"x-ilune-role"`
	}
	if err := node.Decode(&entry); err != nil || entry.OperationID == "" {
		return operation{}, err
	}
	role, err := contractRole(entry.Role)
	if err != nil {
		return operation{}, fmt.Errorf("operation %s: %w", entry.OperationID, err)
	}
	name := strings.ToUpper(entry.OperationID[:1]) + entry.OperationID[1:]
	return operation{name: name, role: role}, nil
}

// The keys of an OpenAPI path item that are operations.
var httpMethods = map[string]bool{
	"get": true, "put": true, "post": true, "delete": true, "options": true, "head": true,
	"patch": true, "trace": true,
}

// operationsByRoute maps each route, such as "POST /api/v1/users/role", to its
// operation and role. An operation without a known x-ilune-role is an error.
func operationsByRoute(contract []byte) (map[string]operation, error) {
	var document struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(contract, &document); err != nil {
		return nil, fmt.Errorf("read the API contract: %w", err)
	}
	routes := map[string]operation{}
	for path, item := range document.Paths {
		for method, node := range item {
			// A path item also has other keys, such as shared parameters.
			if !httpMethods[method] {
				continue
			}
			op, err := operationOf(node)
			if err != nil {
				return nil, fmt.Errorf("%s %s in the API contract: %w", method, path, err)
			}
			if op.name != "" {
				routes[strings.ToUpper(method)+" "+apiBase+path] = op
			}
		}
	}
	return routes, nil
}

func (h *handlers) requestError(w http.ResponseWriter, r *http.Request, err error) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		h.writeError(w, r, err)
		return
	}
	h.writeError(w, r, badRequestError{message: "the request is not valid: " + err.Error()})
}

func (h *handlers) responseError(w http.ResponseWriter, r *http.Request, err error) {
	h.writeError(w, r, err)
}

// writeError writes the error as a problem response. Unexpected errors are
// logged, and the caller gets no details.
func (h *handlers) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var bad badRequestError
	var conflict conflictError
	var tooLarge *http.MaxBytesError
	status, title, detail := http.StatusInternalServerError, "Internal error", ""
	problem := apiserver.Problem{}
	refused := accessRefusal(err)
	switch {
	case errors.As(err, &conflict):
		status, title, detail = http.StatusConflict, "Conflict", conflict.message
		problem.RunId = conflict.runID()
	case errors.Is(err, access.ErrUnauthenticated):
		status, title, detail = http.StatusUnauthorized, "Unauthenticated", firstLine(err)
		w.Header().Set("WWW-Authenticate", `Bearer realm="ilune"`)
	case refused != nil:
		status, title, detail = refused.answer(w, err)
	case errors.As(err, &tooLarge):
		status, title = http.StatusRequestEntityTooLarge, "Request too large"
	case errors.As(err, &bad):
		status, title, detail = http.StatusBadRequest, "Bad request", bad.message
		problem.Errors = bad.problemFields()
	case answersAsBusy(err):
		h.logger.Warn("request over its database time limit", "method", r.Method,
			"path", r.URL.Path, "error", err)
		status, title = http.StatusServiceUnavailable, "Busy"
		detail = "the database did not answer in time; try again shortly"
		w.Header().Set("Retry-After", "30")
	default:
		h.logger.Error("request failed", "method", r.Method, "path", r.URL.Path, "error", err)
		detail = internalDetail(err)
	}
	problem.Title, problem.Status = title, status
	h.writeProblem(w, r, problem, detail)
}

// answersAsBusy reports whether to ask the caller to try again. An error with an
// actionable message is excluded, because it says what has already happened.
func answersAsBusy(err error) bool {
	return overRequestLimit(err) && internalDetail(err) == ""
}

// refusal says how to answer an access error. detail is true if the error
// message is safe to show.
type refusal struct {
	err    error
	status int
	title  string
	detail bool
	// Value of the Retry-After header, in seconds.
	retryAfter string
}

var accessRefusals = []refusal{
	{access.ErrForbidden, http.StatusForbidden, "Forbidden", true, ""},
	{access.ErrInvalidClaim, http.StatusForbidden, "Forbidden", true, ""},
	{access.ErrNotFound, http.StatusNotFound, "Not found", false, ""},
	// The block ends within DenialWindow.
	{
		access.ErrTooManyAttempts, http.StatusTooManyRequests, "Too many attempts", true,
		strconv.Itoa(int(access.DenialWindow.Seconds())),
	},
	{
		access.ErrTooManyClaims, http.StatusTooManyRequests, "Too many attempts", true,
		strconv.Itoa(int(access.DenialWindow.Seconds())),
	},
	{access.ErrClaimInProgress, http.StatusTooManyRequests, "Claim in progress", true, "1"},
	// The other check ends within seconds.
	{access.ErrCheckInProgress, http.StatusTooManyRequests, "Check in progress", true, "1"},
	// Another call to Dex finishes within seconds.
	{access.ErrAccountsBusy, http.StatusTooManyRequests, "Busy", true, "1"},
	// Too many uploads are running. Nothing was stored.
	{ingest.ErrBusy, http.StatusServiceUnavailable, "Busy", true, "30"},
	// This caller has too many uploads running. Nothing was stored.
	{ingest.ErrCallerBusy, http.StatusServiceUnavailable, "Busy", true, "30"},
}

func (r *refusal) answer(w http.ResponseWriter, err error) (int, string, string) {
	if r.retryAfter != "" {
		w.Header().Set("Retry-After", r.retryAfter)
	}
	if !r.detail {
		return r.status, r.title, ""
	}
	return r.status, r.title, firstLine(err)
}

// accessRefusal returns nil if err is not in accessRefusals.
func accessRefusal(err error) *refusal {
	for i := range accessRefusals {
		if errors.Is(err, accessRefusals[i].err) {
			return &accessRefusals[i]
		}
	}
	return nil
}

// For these unexpected errors, the caller is shown the message, because it says
// what to do next.
var actionableErrors = []error{
	access.ErrResetNotRecorded, access.ErrChangeNotRecorded, dexadmin.ErrPasswordSessionsKept,
	dexadmin.ErrLockSessionsKept, dexadmin.ErrLockPasswordKept,
}

// internalDetail returns what the caller may see of an unexpected error. That
// is only the fixed message of an actionable error, never the error's own text.
func internalDetail(err error) string {
	for _, actionable := range actionableErrors {
		if errors.Is(err, actionable) {
			return actionable.Error()
		}
	}
	return ""
}

func (h *handlers) writeProblem(
	w http.ResponseWriter, r *http.Request, problem apiserver.Problem, detail string,
) {
	if detail != "" {
		problem.Detail = &detail
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(problem.Status)
	if err := json.NewEncoder(w).Encode(problem); err != nil {
		h.logger.Warn("write error response", "path", r.URL.Path, "error", err)
	}
}

// errors.Join may have added an audit failure, which the caller must not see.
func firstLine(err error) string {
	line, _, _ := strings.Cut(err.Error(), "\n")
	return line
}

// ClaimBootstrap implements apiserver.StrictServerInterface.
func (h *handlers) ClaimBootstrap(
	ctx context.Context, request apiserver.ClaimBootstrapRequestObject,
) (apiserver.ClaimBootstrapResponseObject, error) {
	if request.Body == nil || request.Body.Token == "" {
		return nil, badRequestError{message: "token is required"}
	}
	if err := h.access.ClaimBootstrap(ctx, principalFrom(ctx), request.Body.Token); err != nil {
		return nil, err
	}
	return apiserver.ClaimBootstrap204Response{}, nil
}

// ListTokens implements apiserver.StrictServerInterface.
func (h *handlers) ListTokens(
	ctx context.Context, _ apiserver.ListTokensRequestObject,
) (apiserver.ListTokensResponseObject, error) {
	rows, err := h.access.ListAPITokens(ctx, principalFrom(ctx))
	if err != nil {
		return nil, err
	}
	tokens := apiserver.ListTokens200JSONResponse{}
	for _, row := range rows {
		tokens = append(tokens, apiserver.APIToken{
			Id: row.ID, Name: row.Name, CreatedBy: row.CreatedBy, Role: apiserver.Role(row.Role),
			Scope:     apiserver.TokenScope(row.Scope),
			ScannerId: uuidPointer(row.ScannerID),
			CreatedAt: row.CreatedAt, ExpiresAt: row.ExpiresAt,
			RevokedAt:  timePointer(row.RevokedAt.Time, row.RevokedAt.Valid),
			LastUsedAt: timePointer(row.LastUsedAt.Time, row.LastUsedAt.Valid),
		})
	}
	return tokens, nil
}

func uuidPointer(id pgtype.UUID) *uuid.UUID {
	if !id.Valid {
		return nil
	}
	value := uuid.UUID(id.Bytes)
	return &value
}

func timePointer(t time.Time, valid bool) *time.Time {
	if !valid {
		return nil
	}
	return &t
}

// CreateToken implements apiserver.StrictServerInterface.
func (h *handlers) CreateToken(
	ctx context.Context, request apiserver.CreateTokenRequestObject,
) (apiserver.CreateTokenResponseObject, error) {
	p := principalFrom(ctx)
	tokenRequest, err := newTokenRequest(request.Body)
	if err != nil {
		return nil, err
	}
	created, err := h.access.CreateAPIToken(ctx, p, tokenRequest)
	if errors.Is(err, access.ErrBadTokenRequest) || errors.Is(err, access.ErrTokenRoleAboveCaller) {
		return nil, badRequestError{message: firstLine(err)}
	}
	if err != nil {
		return nil, err
	}
	return apiserver.CreateToken201JSONResponse(createdToken(p, created)), nil
}

func createdToken(p access.Principal, created access.CreatedToken) apiserver.CreatedAPIToken {
	token := apiserver.CreatedAPIToken{
		Id: created.ID, Name: created.Name, CreatedBy: p.Actor(),
		CreatedAt: created.CreatedAt, Role: apiserver.Role(created.Role),
		Scope: apiserver.TokenScope(created.Scope), ExpiresAt: created.ExpiresAt,
		Token: created.Value,
	}
	if created.ScannerID != uuid.Nil {
		token.ScannerId = &created.ScannerID
	}
	return token
}

func newTokenRequest(body *apiserver.NewAPIToken) (access.TokenRequest, error) {
	if body == nil || strings.TrimSpace(body.Name) == "" || len(body.Name) > maxTokenName {
		return access.TokenRequest{}, badRequestError{
			message: "name is required and must be at most 200 characters",
		}
	}
	lifetime, err := tokenLifetime(body.ExpiresInDays)
	if err != nil {
		return access.TokenRequest{}, err
	}
	if body.Scope != nil && *body.Scope != apiserver.NewAPITokenScopeRole {
		return access.TokenRequest{}, badRequestError{
			message: "scope must be role; a pipeline that uploads scans uses a scanner's token " +
				"(POST /scanners)",
		}
	}
	role, err := tokenRole(body.Role)
	if err != nil {
		return access.TokenRequest{}, err
	}
	return access.TokenRequest{Name: body.Name, Lifetime: lifetime, Role: role}, nil
}

// No role means the caller's role.
func tokenRole(role *apiserver.Role) (access.Role, error) {
	if role == nil {
		return access.RoleNone, nil
	}
	parsed, err := access.ParseRole(string(*role))
	if err != nil || parsed == access.RoleNone {
		return access.RoleNone, badRequestError{
			message: "role must be viewer, operator or administrator",
		}
	}
	return parsed, nil
}

// RevokeToken implements apiserver.StrictServerInterface.
func (h *handlers) RevokeToken(
	ctx context.Context, request apiserver.RevokeTokenRequestObject,
) (apiserver.RevokeTokenResponseObject, error) {
	if err := h.access.RevokeAPIToken(ctx, principalFrom(ctx), request.Id); err != nil {
		return nil, err
	}
	return apiserver.RevokeToken204Response{}, nil
}

const (
	defaultAuditPage = 100
	maxAuditPage     = 500
	maxTokenName     = 200
)

func auditPage(params apiserver.ListAuditParams) (limit int, before int64, err error) {
	limit = defaultAuditPage
	if params.Limit != nil {
		limit = *params.Limit
	}
	if limit < 1 || limit > maxAuditPage {
		return 0, 0, badRequestError{message: "limit must be between 1 and 500"}
	}
	before, err = beforeID(params.BeforeId)
	return limit, before, err
}

// ListAudit implements apiserver.StrictServerInterface.
func (h *handlers) ListAudit(
	ctx context.Context, request apiserver.ListAuditRequestObject,
) (apiserver.ListAuditResponseObject, error) {
	limit, before, err := auditPage(request.Params)
	if err != nil {
		return nil, err
	}
	p := principalFrom(ctx)
	page := apiserver.ListAudit200JSONResponse{Events: []apiserver.AuditEvent{}}
	err = h.access.Store.InWorkspace(ctx, p.Workspace, func(q *db.Queries) error {
		params := db.ListAuditParams{BeforeID: before, PageSize: fetchSize(limit)}
		rows, err := q.ListAudit(ctx, params)
		if err != nil {
			return err
		}
		rows, more := trimPage(rows, limit)
		for _, row := range rows {
			event := apiserver.AuditEvent{
				Id: row.ID, OccurredAt: row.OccurredAt, Actor: row.Actor, Action: row.Action,
				Target: row.Target, Outcome: apiserver.AuditEventOutcome(row.Outcome), Detail: map[string]any{},
			}
			if err := json.Unmarshal(row.Detail, &event.Detail); err != nil {
				return err
			}
			page.Events = append(page.Events, event)
		}
		if more {
			page.NextBeforeId = &rows[len(rows)-1].ID
		}
		return nil
	})
	return page, err
}

// contractRole reads x-ilune-role. It is required, or any signed-in caller could
// use the operation.
func contractRole(name string) (access.Role, error) {
	if name == roleSignedIn {
		return access.RoleNone, nil
	}
	role, err := access.ParseRole(name)
	if err == nil && role == access.RoleNone {
		err = errors.New("x-ilune-role is missing")
	}
	return role, err
}

// refuse records the refusal and returns ErrForbidden, for checks that only a
// handler can make.
func (h *handlers) refuse(ctx context.Context, p access.Principal, operation string) error {
	denied := access.Event{Action: "access.denied", Target: operation, Outcome: access.OutcomeDenied}
	if err := h.access.Audit(ctx, p, denied); err != nil {
		h.logger.Error("record a refusal in the audit log", "operation", operation, "error", err)
	}
	return access.ErrForbidden
}

// The default lifetime is 90 days.
func tokenLifetime(days *int) (time.Duration, error) {
	value := 90
	if days != nil {
		value = *days
	}
	if value < 1 || value > 90 {
		return 0, badRequestError{message: "expires_in_days must be between 1 and 90"}
	}
	return time.Duration(value) * 24 * time.Hour, nil
}
