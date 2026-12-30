package dexadmin_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dexidp/dex/api/v2"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/ilunesec/ilune/internal/dexadmin"
)

// The development user's subject in ID tokens.
const devSubject = "CiQ0ZjNjOGE1NC03YTY1LTRiNTUtOWEwZS03YTFkM2U2ZjJiMTASBWxvY2Fs"

// devUserID reads the user ID from the file that Dex uses, so that the test
// cannot go out of date.
func devUserID(t *testing.T) string {
	t.Helper()
	config, err := os.ReadFile(filepath.Join("..", "..", "deploy", "dex", "dev-user.yaml"))
	if err != nil {
		t.Fatalf("read the development user: %v", err)
	}
	for line := range strings.Lines(string(config)) {
		if id, ok := strings.CutPrefix(strings.TrimSpace(line), "userID:"); ok {
			return strings.TrimSpace(id)
		}
	}
	t.Fatal("the development user file has no user ID")
	return ""
}

// The development user's password is public, and only the web UI's development
// server calls the API from another origin, so only compose.dev.yaml may add
// either.
func TestReleaseSetUpHasNoDevelopmentSettings(t *testing.T) {
	// dex/config.yaml may name dev-user.yaml, because it reads the file only if
	// compose.dev.yaml mounts it.
	markers := map[string][]string{
		"compose.yaml":    {"staticPasswords:", "admin@example.test", "dev-user.yaml", "5173"},
		"dex/config.yaml": {"staticPasswords:", "admin@example.test"},
	}
	for file, unwanted := range markers {
		content, err := fs.ReadFile(os.DirFS(filepath.Join("..", "..", "deploy")), file)
		if err != nil {
			t.Fatalf("read deploy/%s: %v", file, err)
		}
		for _, marker := range unwanted {
			if strings.Contains(string(content), marker) {
				t.Errorf("deploy/%s has %q", file, marker)
			}
		}
	}
}

func TestSubjectMatchesDex(t *testing.T) {
	userID := devUserID(t)
	if got := dexadmin.Subject(userID); got != devSubject {
		t.Errorf("Subject = %q, want Dex's %q", got, devSubject)
	}
	if got, ok := dexadmin.UserID(devSubject); !ok || got != userID {
		t.Errorf("UserID(dev subject) = %q, %v", got, ok)
	}
}

func forwardedSubject(userID, connector string) string {
	var message []byte
	message = protowire.AppendTag(message, 1, protowire.BytesType)
	message = protowire.AppendString(message, userID)
	message = protowire.AppendTag(message, 2, protowire.BytesType)
	message = protowire.AppendString(message, connector)
	return base64.RawURLEncoding.EncodeToString(message)
}

func TestUserIDRefusesOtherSubjects(t *testing.T) {
	if got := forwardedSubject("user", "local"); got != dexadmin.Subject("user") {
		t.Fatalf("the test encodes subjects as %q, Dex as %q", got, dexadmin.Subject("user"))
	}
	for _, subject := range []string{
		"", "not base64!", "alice", forwardedSubject("user", "github"),
		forwardedSubject("", "local"), dexadmin.Subject("user") + "AA",
	} {
		if id, ok := dexadmin.UserID(subject); ok {
			t.Errorf("UserID(%q) = %q, true; want not a local account", subject, id)
		}
	}
}

func TestCertificatesAreCreatedOnceAndNeverMixed(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	reason, err := dexadmin.GenerateCertificates(dir, "dex", now)
	if err != nil || reason == "" {
		t.Fatalf("first run = %q, %v; want created", reason, err)
	}
	key := filepath.Join(dir, dexadmin.DexKeyFile)
	// Windows has no permission bits.
	if runtime.GOOS != "windows" {
		info, err := os.Stat(key)
		if err != nil || info.Mode().Perm() != 0o640 {
			t.Errorf("dex.key mode = %v, %v; want 0640", info.Mode().Perm(), err)
		}
	}
	before, _ := os.ReadFile(key) //nolint:gosec // G304: a file this test created in t.TempDir.
	reason, err = dexadmin.GenerateCertificates(dir, "dex", now)
	after, _ := os.ReadFile(key) //nolint:gosec // G304: a file this test created in t.TempDir.
	if err != nil || reason != "" || string(before) != string(after) {
		t.Errorf("second run = %q, %v, key changed %v; want nothing done", reason, err,
			string(before) != string(after))
	}
	// Without the marker, the files count as the operator's.
	for _, name := range []string{"ilune-generated", dexadmin.ClientCertFile} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := dexadmin.GenerateCertificates(dir, "dex", now); !errors.Is(err,
		dexadmin.ErrPartialCertificates) {
		t.Errorf("with one file missing: error = %v, want ErrPartialCertificates", err)
	}
}

type fakeDex struct {
	api.UnimplementedDexServer
	mu         sync.Mutex
	passwords  map[string]*api.Password // by email
	terminated []string
	mfaResets  []string
	identities []string
	// connectors are sign-in providers by ID. ended lists those whose sessions
	// were ended.
	connectors map[string]*api.Connector
	ended      []string
	// calls records password changes and session ends in order. updateErr and
	// terminateErr make them fail.
	calls        []string
	updateErr    error
	terminateErr error
	// If hold is set, the next account creation waits until it is closed.
	// entered signals that the call arrived.
	hold, entered  chan struct{}
	userIdentities []*api.UserIdentity
	identitiesErr  error
	passwordsErr   error
}

func (f *fakeDex) ListUserIdentities(context.Context, *api.ListUserIdentitiesReq,
) (*api.ListUserIdentitiesResp, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.identitiesErr != nil {
		return nil, f.identitiesErr
	}
	return &api.ListUserIdentitiesResp{Identities: f.userIdentities}, nil
}

func (f *fakeDex) CreatePassword(_ context.Context, req *api.CreatePasswordReq,
) (*api.CreatePasswordResp, error) {
	f.mu.Lock()
	hold, entered := f.hold, f.entered
	f.hold = nil
	f.mu.Unlock()
	if hold != nil {
		close(entered)
		<-hold
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.passwords[req.GetPassword().GetEmail()]; ok {
		return &api.CreatePasswordResp{AlreadyExists: true}, nil
	}
	f.passwords[req.GetPassword().GetEmail()] = req.GetPassword()
	return &api.CreatePasswordResp{}, nil
}

func (f *fakeDex) UpdatePassword(_ context.Context, req *api.UpdatePasswordReq,
) (*api.UpdatePasswordResp, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "update password")
	if f.updateErr != nil {
		return nil, f.updateErr
	}
	password, ok := f.passwords[req.GetEmail()]
	if !ok {
		return &api.UpdatePasswordResp{NotFound: true}, nil
	}
	// Like Dex, an empty field keeps its value.
	if len(req.GetNewHash()) > 0 {
		password.Hash = req.GetNewHash()
	}
	if req.GetNewUsername() != "" {
		password.Username = req.GetNewUsername()
	}
	return &api.UpdatePasswordResp{}, nil
}

func (f *fakeDex) VerifyPassword(_ context.Context, req *api.VerifyPasswordReq,
) (*api.VerifyPasswordResp, error) {
	if req.GetPassword() == "" {
		return nil, status.Error(codes.InvalidArgument, "no password to verify supplied")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	password, ok := f.passwords[req.GetEmail()]
	if !ok {
		return &api.VerifyPasswordResp{NotFound: true}, nil
	}
	err := bcrypt.CompareHashAndPassword(password.GetHash(), []byte(req.GetPassword()))
	return &api.VerifyPasswordResp{Verified: err == nil}, nil
}

func (f *fakeDex) DeletePassword(_ context.Context, req *api.DeletePasswordReq,
) (*api.DeletePasswordResp, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.passwords[req.GetEmail()]
	delete(f.passwords, req.GetEmail())
	return &api.DeletePasswordResp{NotFound: !ok}, nil
}

func (f *fakeDex) ListPasswords(context.Context, *api.ListPasswordReq,
) (*api.ListPasswordResp, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.passwordsErr != nil {
		return nil, f.passwordsErr
	}
	response := &api.ListPasswordResp{}
	for _, password := range f.passwords {
		response.Passwords = append(response.Passwords, password)
	}
	return response, nil
}

func (f *fakeDex) TerminateSessionsByUser(_ context.Context, req *api.TerminateSessionsByUserReq,
) (*api.TerminateSessionsByUserResp, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "end sessions")
	if f.terminateErr != nil {
		return nil, f.terminateErr
	}
	f.terminated = append(f.terminated, req.GetUserId())
	return &api.TerminateSessionsByUserResp{}, nil
}

func (f *fakeDex) ResetMFA(_ context.Context, req *api.ResetMFAReq) (*api.ResetMFAResp, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mfaResets = append(f.mfaResets, req.GetUserId()+"/"+req.GetConnectorId())
	return &api.ResetMFAResp{NotFound: true}, nil
}

func (f *fakeDex) DeleteUserIdentity(_ context.Context, req *api.DeleteUserIdentityReq,
) (*api.DeleteUserIdentityResp, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.identities = append(f.identities, req.GetUserId())
	return &api.DeleteUserIdentityResp{NotFound: true}, nil
}

func (f *fakeDex) carolHash() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	if password, ok := f.passwords["carol@example.test"]; ok {
		return password.GetHash()
	}
	return nil
}

// startDex runs the fake Dex with mutual TLS and returns its address.
func startDex(t *testing.T, dir string) (*fakeDex, string) {
	t.Helper()
	certificate, err := tls.LoadX509KeyPair(filepath.Join(dir, dexadmin.DexCertFile),
		filepath.Join(dir, dexadmin.DexKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	//nolint:gosec // G304: certificates this test created in t.TempDir.
	ca, err := os.ReadFile(filepath.Join(dir, dexadmin.CAFile))
	if err != nil || !pool.AppendCertsFromPEM(ca) {
		t.Fatalf("read the CA: %v", err)
	}
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
	})))
	fake := &fakeDex{
		passwords: map[string]*api.Password{}, connectors: map[string]*api.Connector{},
	}
	api.RegisterDexServer(server, fake)
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	return fake, net.JoinHostPort("localhost", port)
}

func dial(t *testing.T, dir, addr string) *dexadmin.Client {
	t.Helper()
	client, err := dexadmin.Dial(dexadmin.Config{
		Addr: addr, CAFile: filepath.Join(dir, dexadmin.CAFile),
		CertFile: filepath.Join(dir, dexadmin.ClientCertFile),
		KeyFile:  filepath.Join(dir, dexadmin.ClientKeyFile),
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func certificates(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if _, err := dexadmin.GenerateCertificates(dir, "localhost", time.Now()); err != nil {
		t.Fatal(err)
	}
	return dir
}

func matches(hash []byte, password string) bool {
	return bcrypt.CompareHashAndPassword(hash, []byte(password)) == nil
}

// Dex gets only a hash of the password. The password works until it is reset or
// the account is locked.
func TestAccountLifecycle(t *testing.T) {
	dir := certificates(t)
	fake, addr := startDex(t, dir)
	client := dial(t, dir, addr)
	ctx := context.Background()

	userID, password, err := client.Create(ctx, "carol@example.test", "carol")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	hash := fake.carolHash()
	cost, _ := bcrypt.Cost(hash)
	if cost != dexadmin.HashCost() || !matches(hash, password) || len(password) < 32 {
		t.Fatalf("stored hash cost %d, matches %v, password length %d", cost,
			matches(hash, password), len(password))
	}
	if _, _, err := client.Create(ctx, "carol@example.test", "carol"); !errors.Is(err,
		dexadmin.ErrExists) {
		t.Errorf("duplicate create: error = %v, want ErrExists", err)
	}

	reset, err := client.ResetPassword(ctx, userID)
	if err != nil || reset == password || !matches(fake.carolHash(), reset) {
		t.Fatalf("reset = %v; want a new working password", err)
	}
	selfServe(t, client, fake, userID, reset)
	if err := client.Lock(ctx, userID); err != nil {
		t.Fatalf("lock: %v", err)
	}
	if matches(fake.carolHash(), reset) {
		t.Error("the password still works after locking")
	}
	if len(fake.terminated) != 3 || fake.terminated[0] != userID {
		t.Errorf("sessions ended for %v, want %s three times", fake.terminated, userID)
	}
	if err := client.ResetMFA(ctx, userID); err != nil || fake.mfaResets[0] != userID+"/local" {
		t.Errorf("MFA reset = %v, %v", fake.mfaResets, err)
	}
	if err := client.Delete(ctx, userID); err != nil || fake.carolHash() != nil {
		t.Errorf("delete = %v; the password is still there: %v", err,
			fake.carolHash() != nil)
	}
	for name, call := range map[string]func() error{
		"reset": func() error { _, err := client.ResetPassword(ctx, userID); return err },
		"mfa":   func() error { return client.ResetMFA(ctx, userID) },
		"verify": func() error {
			_, err := client.VerifyPassword(ctx, userID, "x")
			return err
		},
		"set": func() error { return client.SetPassword(ctx, userID, "x") },
		"delete": func() error {
			return client.Delete(ctx, userID)
		},
	} {
		if err := call(); !errors.Is(err, dexadmin.ErrNotFound) {
			t.Errorf("%s of a deleted account: error = %v, want ErrNotFound", name, err)
		}
	}
}

// newCarol starts a fake Dex with an account for carol, and returns the client,
// the fake, and her user ID and password.
func newCarol(t *testing.T) (*dexadmin.Client, *fakeDex, string, string) {
	t.Helper()
	dir := certificates(t)
	fake, addr := startDex(t, dir)
	client := dial(t, dir, addr)
	userID, password, err := client.Create(context.Background(), "carol@example.test", "carol")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	return client, fake, userID, password
}

// takeCalls returns the calls since the last takeCalls.
func (f *fakeDex) takeCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	calls := f.calls
	f.calls = nil
	return calls
}

func (f *fakeDex) failEndingSessions() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.terminateErr = status.Error(codes.Unavailable, "sessions unavailable")
	return f.terminateErr
}

// In the other order, the old password could start a session after the sessions
// ended.
func TestLockChangesThePasswordBeforeEndingSessions(t *testing.T) {
	client, fake, userID, password := newCarol(t)
	ctx := context.Background()
	if err := client.Lock(ctx, userID); err != nil {
		t.Fatalf("lock: %v", err)
	}
	want := []string{"update password", "end sessions"}
	if got := fake.takeCalls(); !slices.Equal(got, want) {
		t.Errorf("lock made calls %q, want %q", got, want)
	}
	if matches(fake.carolHash(), password) {
		t.Error("the password still works after locking")
	}

	password, err := client.ResetPassword(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	refused := fake.failEndingSessions()
	err = client.Lock(ctx, userID)
	if !errors.Is(err, refused) || !errors.Is(err, dexadmin.ErrLockSessionsKept) {
		t.Errorf("lock with sessions failing: error = %v, want ErrLockSessionsKept", err)
	}
	if matches(fake.carolHash(), password) {
		t.Error("the old password still works after a lock whose session end failed")
	}
}

// Dex refuses to change passwords of accounts in its own configuration.
func (f *fakeDex) failChangingPasswords() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updateErr = status.Error(codes.FailedPrecondition, "static passwords are read-only")
	return f.updateErr
}

// Unlike Lock, SetPassword keeps the sessions if Dex refuses the change.
func TestLockEndsSessionsWhenThePasswordCannotChange(t *testing.T) {
	client, fake, userID, _ := newCarol(t)
	ctx := context.Background()
	fake.takeCalls()
	refused := fake.failChangingPasswords()

	err := client.Lock(ctx, userID)
	if !errors.Is(err, refused) || !errors.Is(err, dexadmin.ErrLockPasswordKept) {
		t.Errorf("lock with the change refused: error = %v, want ErrLockPasswordKept", err)
	}
	want := []string{"update password", "end sessions"}
	if got := fake.takeCalls(); !slices.Equal(got, want) {
		t.Errorf("lock with the change refused made calls %q, want %q", got, want)
	}

	if err := client.SetPassword(ctx, userID, "a passphrase I chose"); !errors.Is(err, refused) ||
		errors.Is(err, dexadmin.ErrPasswordSessionsKept) {
		t.Errorf("set password with the change refused: error = %v, want only the refusal", err)
	}
	want = []string{"update password"}
	if got := fake.takeCalls(); !slices.Equal(got, want) {
		t.Errorf("set password with the change refused made calls %q, want %q", got, want)
	}
}

func TestSetPasswordReportsSessionsKept(t *testing.T) {
	client, fake, userID, _ := newCarol(t)
	refused := fake.failEndingSessions()
	const chosen = "a passphrase I chose"
	err := client.SetPassword(context.Background(), userID, chosen)
	if !errors.Is(err, dexadmin.ErrPasswordSessionsKept) || !errors.Is(err, refused) {
		t.Errorf("set password with sessions failing: error = %v, want ErrPasswordSessionsKept",
			err)
	}
	if !matches(fake.carolHash(), chosen) {
		t.Error("the chosen password was not kept when ending the sessions failed")
	}
}

// It must not claim that the account is locked.
func TestLockReportsBothFailures(t *testing.T) {
	client, fake, userID, _ := newCarol(t)
	changeRefused := fake.failChangingPasswords()
	endRefused := fake.failEndingSessions()
	err := client.Lock(context.Background(), userID)
	if !errors.Is(err, changeRefused) || !errors.Is(err, endRefused) ||
		errors.Is(err, dexadmin.ErrLockSessionsKept) || errors.Is(err, dexadmin.ErrLockPasswordKept) {
		t.Errorf("lock with both failing: error = %v, want both failures and no lock", err)
	}
}

// This also applies if the password could not be changed.
func TestLockEndsSessionsAfterTheCallerLeaves(t *testing.T) {
	client, fake, userID, _ := newCarol(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := client.Lock(ctx, userID)
	if !errors.Is(err, dexadmin.ErrLockPasswordKept) {
		t.Errorf("lock after the caller left: error = %v, want ErrLockPasswordKept", err)
	}
	if got := fake.takeCalls(); !slices.Contains(got, "end sessions") {
		t.Errorf("lock after the caller left made calls %q, want the sessions ended", got)
	}
}

// There is no password to lock, so only the sessions are ended.
func TestLockingAnAccountDexNoLongerHas(t *testing.T) {
	client, fake, userID, _ := newCarol(t)
	ctx := context.Background()
	if err := client.Delete(ctx, userID); err != nil {
		t.Fatal(err)
	}
	fake.takeCalls()
	if err := client.Lock(ctx, userID); err != nil {
		t.Errorf("lock of an account Dex no longer has: %v", err)
	}
	if got := fake.takeCalls(); !slices.Equal(got, []string{"end sessions"}) {
		t.Errorf("lock of an account Dex no longer has made calls %q, want the sessions ended",
			got)
	}
	refused := fake.failEndingSessions()
	err := client.Lock(ctx, userID)
	if !errors.Is(err, dexadmin.ErrLockSessionsKept) || !errors.Is(err, refused) ||
		errors.Is(err, dexadmin.ErrNotFound) {
		t.Errorf("lock with sessions failing: error = %v, want ErrLockSessionsKept", err)
	}
}

// Otherwise a failure could leave a new password that nobody received.
func TestResetEndsSessionsBeforeChangingThePassword(t *testing.T) {
	client, fake, userID, _ := newCarol(t)
	ctx := context.Background()
	fake.takeCalls()
	password, err := client.ResetPassword(ctx, userID)
	if err != nil {
		t.Fatalf("reset: %v", err)
	}
	want := []string{"end sessions", "update password"}
	if got := fake.takeCalls(); !slices.Equal(got, want) {
		t.Errorf("reset made calls %q, want %q", got, want)
	}

	refused := fake.failEndingSessions()
	if reset, err := client.ResetPassword(ctx, userID); !errors.Is(err, refused) || reset != "" {
		t.Errorf("reset with sessions failing = %q, %v; want no password and the error",
			reset, err)
	}
	if !matches(fake.carolHash(), password) {
		t.Error("a reset whose session end failed still changed the password")
	}
}

// selfServe checks a password and then sets a new one.
func selfServe(t *testing.T, client *dexadmin.Client, fake *fakeDex, userID, password string) {
	t.Helper()
	ctx := context.Background()
	for attempt, want := range map[string]bool{password: true, password + "x": false} {
		if got, err := client.VerifyPassword(ctx, userID, attempt); err != nil || got != want {
			t.Errorf("verify %q = %v, %v; want %v", attempt, got, err, want)
		}
	}
	const chosen = "a passphrase I chose"
	if err := client.SetPassword(ctx, userID, chosen); err != nil ||
		!matches(fake.carolHash(), chosen) {
		t.Fatalf("set password = %v; want the chosen password to work", err)
	}
}

func TestDexRefusesAnUnknownClient(t *testing.T) {
	dir := certificates(t)
	fake, addr := startDex(t, dir)
	other := certificates(t)
	client, err := dexadmin.Dial(dexadmin.Config{
		Addr: addr, CAFile: filepath.Join(dir, dexadmin.CAFile),
		CertFile: filepath.Join(other, dexadmin.ClientCertFile),
		KeyFile:  filepath.Join(other, dexadmin.ClientKeyFile),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), hangLimit)
	defer cancel()
	_, _, err = client.Create(ctx, "mallory@example.test", "mallory")
	if err == nil || fake.hasAccount("mallory@example.test") {
		t.Errorf("Dex accepted a client certificate from another authority: %v", err)
	}
	if status.Code(err) != codes.Unavailable {
		t.Errorf("call with an unknown client certificate = %v; want the connection refused", err)
	}
}

// They are kept even when they are about to expire.
func TestOwnCertificatesAreNeverReplaced(t *testing.T) {
	dir := t.TempDir()
	issued := time.Now().Add(-2 * 365 * 24 * time.Hour).Add(24 * time.Hour)
	if _, err := dexadmin.GenerateCertificates(dir, "localhost", issued); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "ilune-generated")); err != nil {
		t.Fatal(err)
	}
	before := read(t, dir, dexadmin.DexCertFile)
	reason, err := dexadmin.GenerateCertificates(dir, "localhost", time.Now())
	if err != nil || reason != "" || read(t, dir, dexadmin.DexCertFile) != before {
		t.Errorf("own certificates expiring tomorrow = %q, %v; want them left alone", reason, err)
	}
	dir = certificates(t)
	if err := os.Remove(filepath.Join(dir, "ilune-generated")); err != nil {
		t.Fatal(err)
	}
	_, addr := startDex(t, dir)
	client := dial(t, dir, addr)
	if _, _, err := client.Create(context.Background(), "carol@example.test", "carol"); err != nil {
		t.Errorf("the operator's certificates do not work: %v", err)
	}
}

func read(t *testing.T, dir, name string) string {
	t.Helper()
	//nolint:gosec // G304: a file this test created in t.TempDir.
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// Both containers can read the folder.
func TestNoCAKeyIsKept(t *testing.T) {
	dir := certificates(t)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if key := read(t, dir, entry.Name()); entry.Name() != dexadmin.DexKeyFile &&
			entry.Name() != dexadmin.ClientKeyFile && strings.Contains(key, "PRIVATE KEY") {
			t.Errorf("%s holds a private key", entry.Name())
		}
	}
}

func TestGeneratedCertificatesAreRenewed(t *testing.T) {
	dir := t.TempDir()
	issued := time.Now().Add(-2*365*24*time.Hour + 40*24*time.Hour)
	if _, err := dexadmin.GenerateCertificates(dir, "localhost", issued); err != nil {
		t.Fatal(err)
	}
	before := read(t, dir, dexadmin.DexCertFile)
	if reason, err := dexadmin.GenerateCertificates(dir, "localhost", time.Now()); err != nil ||
		reason != "" {
		t.Errorf("40 days before expiry = %q, %v; want kept", reason, err)
	}
	reason, err := dexadmin.GenerateCertificates(dir, "localhost", time.Now().Add(15*24*time.Hour))
	if err != nil || reason == "" || read(t, dir, dexadmin.DexCertFile) == before {
		t.Errorf("25 days before expiry = %q, %v; want a new set", reason, err)
	}
	// The renewed certificates must work for a real call.
	dir = t.TempDir()
	issued = time.Now().Add(-2*365*24*time.Hour + 15*24*time.Hour)
	if _, err := dexadmin.GenerateCertificates(dir, "localhost", issued); err != nil {
		t.Fatal(err)
	}
	if reason, err := dexadmin.GenerateCertificates(dir, "localhost", time.Now()); err != nil ||
		reason == "" {
		t.Fatalf("15 days before expiry = %q, %v; want a new set", reason, err)
	}
	_, addr := startDex(t, dir)
	client := dial(t, dir, addr)
	if _, _, err := client.Create(context.Background(), "carol@example.test", "carol"); err != nil {
		t.Errorf("the renewed certificates do not work: %v", err)
	}
}

// An unconfirmed code and another provider's identity do not count. A Dex
// failure is an error, not an empty result.
func TestMFAEnrolments(t *testing.T) {
	dir := certificates(t)
	fake, addr := startDex(t, dir)
	client := dial(t, dir, addr)
	early := time.Date(2026, 11, 3, 9, 0, 0, 0, time.UTC)
	late := early.Add(6 * 24 * time.Hour)
	secret := func(at time.Time, confirmed bool) *api.MFADeviceInfo {
		return &api.MFADeviceInfo{MfaSecret: &api.MFASecret{
			Type: "TOTP", Confirmed: confirmed, CreatedAt: at.Unix(),
		}}
	}
	fake.userIdentities = []*api.UserIdentity{
		{
			UserId: "two-codes", ConnectorId: "local",
			MfaDevices: []*api.MFADeviceInfo{secret(late, true), secret(early, true)},
		},
		{
			UserId: "unconfirmed", ConnectorId: "local",
			MfaDevices: []*api.MFADeviceInfo{secret(early, false)},
		},
		{UserId: "none", ConnectorId: "local"},
		{
			UserId: "undated", ConnectorId: "local",
			MfaDevices: []*api.MFADeviceInfo{secret(time.Unix(0, 0), true)},
		},
		{
			UserId: "sso", ConnectorId: "ilune-entra-x",
			MfaDevices: []*api.MFADeviceInfo{secret(early, true)},
		},
	}
	enrolled, err := client.MFAEnrolments(context.Background())
	undated, ok := enrolled["undated"]
	if err != nil || len(enrolled) != 2 || !enrolled["two-codes"].Equal(early) || !ok ||
		!undated.IsZero() {
		t.Errorf("enrolments = %v, %v; want two-codes at %v and undated with no time",
			enrolled, err, early)
	}
	fake.identitiesErr = errors.New("dex is down")
	if enrolled, err := client.MFAEnrolments(context.Background()); err == nil || enrolled != nil {
		t.Errorf("with Dex failing: %v, %v; want an error", enrolled, err)
	}
}

// Only verified provider addresses match.
func TestSubjectsByEmail(t *testing.T) {
	client, fake, userID, _ := newCarol(t)
	fake.userIdentities = []*api.UserIdentity{
		{UserId: userID, ConnectorId: "local", Email: "carol@example.test", EmailVerified: true},
		{
			UserId: "carol-sso", ConnectorId: "ilune-entra-x", Email: "Carol@Example.test",
			EmailVerified: true,
		},
		{UserId: "claims-carol", ConnectorId: "ilune-oidc-x", Email: "carol@example.test"},
		{
			UserId: "dave-sso", ConnectorId: "ilune-entra-x", Email: "dave@example.test",
			EmailVerified: true,
		},
	}
	ctx := context.Background()
	got, err := client.SubjectsByEmail(ctx, "CAROL@example.test")
	want := []string{dexadmin.Subject(userID), forwardedSubject("carol-sso", "ilune-entra-x")}
	slices.Sort(want)
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("SubjectsByEmail = %v, %v; want %v", got, err, want)
	}
	if got, err := client.SubjectsByEmail(ctx, "nobody@example.test"); err != nil ||
		len(got) != 0 {
		t.Errorf("for an unknown address: %v, %v; want none", got, err)
	}
	fake.identitiesErr = errors.New("identities are down")
	if _, err := client.SubjectsByEmail(ctx, "carol@example.test"); err == nil ||
		!strings.Contains(err.Error(), "identities are down") {
		t.Errorf("with the identities failing: %v, want their error", err)
	}
	fake.passwordsErr = errors.New("passwords are down")
	if _, err := client.SubjectsByEmail(ctx, "carol@example.test"); err == nil ||
		!strings.Contains(err.Error(), "passwords are down") {
		t.Errorf("with the local accounts failing: %v, want their error", err)
	}
}
