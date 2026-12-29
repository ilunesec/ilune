package discovery

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode"
)

// ReadOnly returns a copy of client that refuses requests that could change a
// source or return a secret. A nil client stays nil. It allows only:
//
//   - GET and HEAD
//   - a POST to a path that ends in one of readOnlyPosts
//   - a POST whose X-Amz-Target header is one of readOnlyTargets
//
// A connector declares both lists in its metadata. A POST is also refused if a
// server could read its address as a different path. Whatever the method,
// ReadOnly also refuses a path in secretReads, and a path that it cannot
// decode.
func ReadOnly(client *http.Client, readOnlyPosts, readOnlyTargets []string) *http.Client {
	if client == nil {
		return nil
	}
	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	guarded := *client
	guarded.Transport = &readOnlyTransport{
		base: base, posts: readOnlyPosts, targets: readOnlyTargets,
	}
	return &guarded
}

// secretRead is a path whose response holds credentials even for a GET, so
// checking the method is not enough.
type secretRead struct {
	// segments match consecutive path segments case-insensitively, because
	// Azure Resource Manager paths are case-insensitive. "*" matches any one
	// segment.
	segments []string
	reason   string
}

// secretReads are the paths that the guard refuses for any method. Each entry
// says why no connector may read its response.
//
// Some resources can hold a secret among their other properties, such as an
// ExpressRoute circuit. They are not listed, because refusing them would hide
// the resource itself. A connector that reads one must leave the secret out.
var secretReads = []secretRead{
	{
		// An Azure Automation account's agent registration information holds
		// the primary and secondary keys that register Hybrid Runbook Workers
		// and DSC nodes with the account.
		segments: []string{
			"Microsoft.Automation", "automationAccounts", "*", "agentRegistrationInformation",
		},
		reason: "it returns the Automation account's agent registration keys",
	},
	{
		// The shared key of a VPN gateway connection authenticates both ends of
		// the tunnel.
		segments: []string{"Microsoft.Network", "connections", "*", "sharedKey"},
		reason:   "it returns the VPN gateway connection's shared key",
	},
	{
		// Whoever holds a circuit's authorization key can connect a virtual
		// network to the circuit. The list returns the keys too.
		segments: []string{"Microsoft.Network", "expressRouteCircuits", "*", "authorizations"},
		reason:   "it returns the ExpressRoute circuit's authorization keys",
	},
	{
		// Whoever holds a port's authorization key can create a circuit on the
		// port. The list returns the keys too.
		segments: []string{"Microsoft.Network", "expressRoutePorts", "*", "authorizations"},
		reason:   "it returns the ExpressRoute port's authorization keys",
	},
	{
		// A private cloud's authorizations hold the keys that connect a gateway
		// to its ExpressRoute circuit.
		segments: []string{"Microsoft.AVS", "privateClouds", "*", "authorizations"},
		reason:   "it returns the private cloud's ExpressRoute authorization keys",
	},
	{
		// An HCX enterprise site holds the key that activates an on-premises HCX
		// appliance against the private cloud.
		segments: []string{"Microsoft.AVS", "privateClouds", "*", "hcxEnterpriseSites"},
		reason:   "it returns the private cloud's HCX activation keys",
	},
	{
		// Azure requires a POST to list most Cosmos DB account keys. A GET
		// still returns the read-only keys, which can read all data in the
		// account.
		segments: []string{"Microsoft.DocumentDB", "databaseAccounts", "*", "readonlykeys"},
		reason:   "it returns the Cosmos DB account's read-only keys",
	},
	{
		// The token can be exchanged for the function app's master key.
		segments: []string{"Microsoft.Web", "sites", "*", "functions", "admin", "token"},
		reason:   "it returns a token for the function app's master key",
	},
	{
		// A deployment slot has its own token and master key.
		segments: []string{
			"Microsoft.Web", "sites", "*", "slots", "*", "functions", "admin", "token",
		},
		reason: "it returns a token for the function app slot's master key",
	},
	{
		// The publishing user is the caller's own App Service deployment
		// account. Its response has fields for the password and its hash.
		segments: []string{"Microsoft.Web", "publishingUsers", "web"},
		reason:   "it returns the App Service publishing password",
	},
	{
		// App Service keeps the caller's OAuth tokens for source control
		// providers such as GitHub here. The list returns the tokens too.
		segments: []string{"Microsoft.Web", "sourcecontrols"},
		reason:   "it returns source control OAuth tokens",
	},
	{
		// Unlike most listKeys operations, this one is a GET.
		segments: []string{"Microsoft.MachineLearning", "webServices", "*", "listKeys"},
		reason:   "it returns the Machine Learning web service's access keys",
	},
	{
		// A vault's extended information holds its integrity and encryption keys.
		segments: []string{
			"Microsoft.RecoveryServices", "vaults", "*", "extendedInformation", "vaultExtendedInfo",
		},
		reason: "it returns the Recovery Services vault's integrity and encryption keys",
	},
	{
		// The result of a job export holds a SAS key for the blob that has the
		// exported jobs.
		segments: []string{
			"Microsoft.RecoveryServices", "vaults", "*", "backupJobs", "operationResults",
		},
		reason: "it returns the SAS key of a backup job export",
	},
	{
		// Backup vaults return the same export result under another path.
		segments: []string{
			"Microsoft.DataProtection", "backupVaults", "*", "backupJobs", "operations",
		},
		reason: "it returns the SAS key of a backup job export",
	},
	{
		// A query parameter can make this return the lab user's secret values,
		// and the guard checks only the path.
		segments: []string{"Microsoft.DevTestLab", "labs", "*", "users", "*", "secrets"},
		reason:   "it can return the values of the lab user's secrets",
	},
}

// RefusedError is the error for a request that the read-only guard did not
// send. The conformance suite looks for this type, so it always agrees with the
// guard.
type RefusedError struct {
	Method string
	Path   string
	Reason string
}

func (e *RefusedError) Error() string {
	return fmt.Sprintf("refused %s request to %s: %s", e.Method, e.Path, e.Reason)
}

type readOnlyTransport struct {
	base    http.RoundTripper
	posts   []string
	targets []string
}

func (t *readOnlyTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if path, reason, refused := refusedSecretRead(request.URL); refused {
		return nil, &RefusedError{Method: request.Method, Path: path, Reason: reason}
	}
	if !t.allowed(request) {
		return nil, &RefusedError{
			Method: request.Method, Path: request.URL.Path, Reason: "a connector may only read",
		}
	}
	return t.base.RoundTrip(request)
}

func (t *readOnlyTransport) allowed(request *http.Request) bool {
	switch request.Method {
	case http.MethodGet, http.MethodHead:
		return true
	case http.MethodPost:
		if !unambiguous(request.URL) {
			return false
		}
		target := request.Header.Get("X-Amz-Target")
		return slices.ContainsFunc(t.posts, func(suffix string) bool {
			return strings.HasSuffix(request.URL.Path, suffix)
		}) || (target != "" && slices.Contains(t.targets, target))
	default:
		return false
	}
}

// unambiguous reports whether no server resolves location to another path or
// cuts it short. A POST is allowed by how its path ends, or by a header that
// says nothing about the path, so the path must end where it seems to. Opaque
// replaces the path in the request that is sent.
func unambiguous(location *url.URL) bool {
	// Path has a slash where the request has %2F, which some servers do not read
	// as a separator.
	if location.Opaque != "" || strings.Contains(strings.ToUpper(location.RawPath), "%2F") {
		return false
	}
	decoded, err := decodeFully(location.Path)
	if err != nil || strings.ContainsFunc(decoded, endsPath) {
		return false
	}
	literal, resolved := pathSegments(decoded)
	return slices.Equal(literal, resolved)
}

// endsPath reports whether a server could take r as the end of the path, or of a
// segment. Some do so for a semicolon, or after they decode the path again.
func endsPath(r rune) bool {
	return r == '?' || r == '#' || r == ';' || unicode.IsControl(r)
}

// refusedSecretRead reports whether location is a path in secretReads. A path
// that cannot be decoded is refused too. It checks the decoded path, and also
// Opaque, because Opaque replaces the path in the request that is sent. The raw
// encoded path needs no check, because it decodes to Path, which decodeFully
// decodes further. It returns the path that matched, so that the error names
// the request even if only Opaque is set. Any authority in an opaque address is
// left out, because it may contain a user name and password that the error must
// not show.
func refusedSecretRead(location *url.URL) (matched, reason string, refused bool) {
	opaque, _, _ := strings.Cut(location.Opaque, "?")
	if authority, found := strings.CutPrefix(opaque, "//"); found {
		_, path, _ := strings.Cut(authority, "/")
		opaque = "/" + path
	}
	for _, path := range []string{location.Path, opaque} {
		decoded, err := decodeFully(path)
		if err != nil {
			return path, fmt.Sprintf("its path does not decode: %v", err), true
		}
		literal, resolved := pathSegments(decoded)
		for _, read := range secretReads {
			if containsSegments(literal, read.segments) ||
				containsSegments(resolved, read.segments) {
				return path, read.reason, true
			}
		}
	}
	return "", "", false
}

// pathSegments splits a decoded path into non-empty segments, in two ways:
//
//   - literal keeps "." and "..", for a server that keeps them
//   - resolved drops "." and lets ".." remove the segment before it, for a
//     server that resolves them
//
// A backslash also separates segments, because some servers read it as a slash.
// Empty segments are dropped, because a server may merge double and trailing
// slashes. A segment ends at a ";" or "?" that decoding revealed.
func pathSegments(path string) (literal, resolved []string) {
	separator := func(r rune) bool { return r == '/' || r == '\\' }
	for segment := range strings.FieldsFuncSeq(path, separator) {
		segment, _, _ = strings.Cut(segment, ";")
		segment, _, _ = strings.Cut(segment, "?")
		if segment == "" {
			continue
		}
		literal = append(literal, segment)
		switch segment {
		case ".":
		case "..":
			resolved = resolved[:max(len(resolved)-1, 0)]
		default:
			resolved = append(resolved, segment)
		}
	}
	return literal, resolved
}

// maxDecodes limits the work decodeFully does on a crafted path, which could
// otherwise cost one pass per escape. No real path is encoded this deep.
const maxDecodes = 32

// decodeFully decodes path until it stops changing, so that an encoded slash or
// letter cannot hide a refused path from a server that decodes it more than
// once. It returns an error, and the caller refuses the request, if the path
// cannot be decoded or still changes after maxDecodes passes.
func decodeFully(path string) (string, error) {
	for range maxDecodes {
		next, err := url.PathUnescape(escapeStrayPercents(path))
		if err != nil {
			return "", err
		}
		if next == path {
			return path, nil
		}
		path = next
	}
	return "", fmt.Errorf("still encoded after %d decodes", maxDecodes)
}

// escapeStrayPercents escapes each "%" that does not start a valid escape, so
// that one malformed escape does not stop the valid ones around it from being
// decoded.
func escapeStrayPercents(path string) string {
	var escaped strings.Builder
	for i := range len(path) {
		if path[i] == '%' && !validEscapeAt(path, i) {
			escaped.WriteString("%25")
			continue
		}
		escaped.WriteByte(path[i])
	}
	return escaped.String()
}

func validEscapeAt(path string, i int) bool {
	return i+2 < len(path) && isHex(path[i+1]) && isHex(path[i+2])
}

func isHex(c byte) bool {
	return strings.IndexByte("0123456789abcdefABCDEF", c) >= 0
}

func containsSegments(segments, pattern []string) bool {
	for start := 0; start+len(pattern) <= len(segments); start++ {
		if matchesAt(segments[start:], pattern) {
			return true
		}
	}
	return false
}

func matchesAt(segments, pattern []string) bool {
	for i, want := range pattern {
		// Windows-hosted servers drop trailing dots and spaces from a segment.
		segment := strings.TrimRight(segments[i], ". ")
		if want != "*" && !strings.EqualFold(segment, want) {
			return false
		}
	}
	return true
}
