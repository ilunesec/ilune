package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dexidp/dex/api/v2"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/internal/dexadmin"
)

// accountsDex is a fake Dex. It keeps the local accounts it is asked to create, as Dex's password
// store would.
type accountsDex struct {
	api.UnimplementedDexServer
	mu        sync.Mutex
	passwords map[string]*api.Password // by email
	// identities are the people who signed in through Dex. calls are the changes Dex was asked to
	// make to accounts, in order.
	identities []*api.UserIdentity
	calls      []string
}

func (f *accountsDex) CreatePassword(_ context.Context, req *api.CreatePasswordReq,
) (*api.CreatePasswordResp, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.passwords[req.GetPassword().GetEmail()]; ok {
		return &api.CreatePasswordResp{AlreadyExists: true}, nil
	}
	f.passwords[req.GetPassword().GetEmail()] = req.GetPassword()
	return &api.CreatePasswordResp{}, nil
}

func (f *accountsDex) carol() *api.Password {
	return f.account("carol@example.test")
}

func (f *accountsDex) account(email string) *api.Password {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.passwords[email]
}

// startAccountsDex serves the fake over mutual TLS, as Compose's Dex does, sets
// the ILUNE_DEX_GRPC_* settings the ilune-server container has, and returns it.
func startAccountsDex(t *testing.T) *accountsDex {
	t.Helper()
	dir := t.TempDir()
	if _, err := dexadmin.GenerateCertificates(dir, "localhost", time.Now()); err != nil {
		t.Fatal(err)
	}
	certificate, err := tls.LoadX509KeyPair(filepath.Join(dir, dexadmin.DexCertFile),
		filepath.Join(dir, dexadmin.DexKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	ca, err := fs.ReadFile(os.DirFS(dir), dexadmin.CAFile)
	if err != nil || !pool.AppendCertsFromPEM(ca) {
		t.Fatalf("read the CA: %v", err)
	}
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
	})))
	fake := &accountsDex{passwords: map[string]*api.Password{}}
	api.RegisterDexServer(server, fake)
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	t.Setenv("ILUNE_DEX_GRPC_ADDR", net.JoinHostPort("localhost", port))
	t.Setenv("ILUNE_DEX_GRPC_CA", filepath.Join(dir, dexadmin.CAFile))
	t.Setenv("ILUNE_DEX_GRPC_CERT", filepath.Join(dir, dexadmin.ClientCertFile))
	t.Setenv("ILUNE_DEX_GRPC_KEY", filepath.Join(dir, dexadmin.ClientKeyFile))
	return fake
}

func runCreateAccount(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(t.Context(), append([]string{"create-account"}, args...), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestCreateAccountPrintsThePasswordDexKeepsAHashOf(t *testing.T) {
	dex := startControlPlane(t)
	code, stdout, stderr := runCreateAccount(t,
		"--email", "carol@example.test", "--username", "carol")
	if code != cli.ExitOK {
		t.Fatalf("exit code %d, stderr %q", code, stderr)
	}
	password := strings.TrimSuffix(stdout, "\n")
	if strings.ContainsAny(password, " \n") || len(password) < 32 {
		t.Fatalf("stdout = %q, want the password alone", stdout)
	}
	account := dex.carol()
	if account == nil || account.GetUsername() != "carol" || account.GetUserId() == "" {
		t.Fatalf("Dex has %v, want carol's account", account)
	}
	if bcrypt.CompareHashAndPassword(account.GetHash(), []byte(password)) != nil {
		t.Error("Dex's hash does not match the printed password")
	}
	if strings.Contains(stderr, password) {
		t.Error("stderr repeats the password")
	}
	// The API's calls for local accounts take the subject.
	if !strings.Contains(stderr, dexadmin.Subject(account.GetUserId())) {
		t.Errorf("stderr %q does not name the account's subject", stderr)
	}
}

// brokenWriter fails every write, as a closed pipe would.
type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

func TestCreateAccountSaysWhenThePasswordWasNotWritten(t *testing.T) {
	startControlPlane(t)
	var stderr bytes.Buffer
	code := run(t.Context(), []string{
		"create-account", "--email", "carol@example.test", "--username", "carol",
	}, brokenWriter{}, &stderr)
	if code != cli.ExitFailed || !strings.Contains(stderr.String(), "was created") ||
		strings.Contains(stderr.String(), "shown only this once") {
		t.Errorf("exit code %d, stderr %q; want a failure that says the account exists",
			code, stderr.String())
	}
}

func TestCreateAccountStopsWhenCancelled(t *testing.T) {
	dex := startControlPlane(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var stdout, stderr bytes.Buffer
	code := run(ctx, []string{
		"create-account", "--email", "carol@example.test", "--username", "carol",
	}, &stdout, &stderr)
	if code != cli.ExitFailed || stdout.Len() != 0 || dex.carol() != nil {
		t.Errorf("exit code %d, stdout %q, stderr %q; want nothing created", code,
			stdout.String(), stderr.String())
	}
}

func TestCreateAccountRefusesAnEmailDexHas(t *testing.T) {
	dex := startControlPlane(t)
	if code, _, stderr := runCreateAccount(t,
		"--email", "carol@example.test", "--username", "carol"); code != cli.ExitOK {
		t.Fatalf("first: exit code %d, stderr %q", code, stderr)
	}
	before := dex.carol().GetHash()
	code, stdout, stderr := runCreateAccount(t,
		"--email", "carol@example.test", "--username", "carol2")
	if code != cli.ExitFailed || stdout != "" || !strings.Contains(stderr, "already exists") {
		t.Errorf("second: exit code %d, stdout %q, stderr %q; want refused", code, stdout, stderr)
	}
	if !bytes.Equal(dex.carol().GetHash(), before) {
		t.Error("the refused call changed the existing account")
	}
}

func TestCreateAccountRefusesBadInputBeforeCallingDex(t *testing.T) {
	dex := startAccountsDex(t)
	tests := []struct {
		name string
		args []string
	}{
		{"no email", []string{"--username", "carol"}},
		{"no username", []string{"--email", "carol@example.test"}},
		{"empty username", []string{"--email", "carol@example.test", "--username", "  "}},
		{"long username", []string{
			"--email", "carol@example.test",
			"--username", strings.Repeat("c", 101),
		}},
		{"not an address", []string{"--email", "carol", "--username", "carol"}},
		{"named address", []string{"--email", "Carol <carol@example.test>", "--username", "c"}},
		{"long email", []string{
			"--email", strings.Repeat("c", 250) + "@example.test",
			"--username", "carol",
		}},
		{"extra argument", []string{"--email", "carol@example.test", "--username", "c", "x"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			code, stdout, _ := runCreateAccount(t, test.args...)
			if code != cli.ExitUsage || stdout != "" {
				t.Errorf("exit code %d, stdout %q; want a usage error", code, stdout)
			}
		})
	}
	dex.mu.Lock()
	defer dex.mu.Unlock()
	if len(dex.passwords) != 0 {
		t.Errorf("Dex has %d accounts, want none", len(dex.passwords))
	}
}

func TestCreateAccountNeedsDex(t *testing.T) {
	account := []string{"--email", "carol@example.test", "--username", "carol"}
	t.Run("no settings", func(t *testing.T) {
		useControlPlaneSettings(t, unusedDatabase)
		for _, name := range []string{"ADDR", "CA", "CERT", "KEY"} {
			t.Setenv("ILUNE_DEX_GRPC_"+name, "")
		}
		code, _, stderr := runCreateAccount(t, account...)
		if code != cli.ExitFailed || !strings.Contains(stderr, "set ILUNE_DEX_GRPC_ADDR") ||
			!strings.Contains(stderr, "ilune-server container") {
			t.Errorf("exit code %d, stderr %q", code, stderr)
		}
	})
	t.Run("some settings", func(t *testing.T) {
		startAccountsDex(t)
		useControlPlaneSettings(t, unusedDatabase)
		t.Setenv("ILUNE_DEX_GRPC_KEY", "")
		code, _, stderr := runCreateAccount(t, account...)
		if code != cli.ExitFailed || !strings.Contains(stderr, "ILUNE_DEX_GRPC_KEY") {
			t.Errorf("exit code %d, stderr %q", code, stderr)
		}
	})
	t.Run("unreadable CA", func(t *testing.T) {
		startControlPlane(t)
		t.Setenv("ILUNE_DEX_GRPC_CA", filepath.Join(t.TempDir(), "missing.crt"))
		code, _, stderr := runCreateAccount(t, account...)
		if code != cli.ExitFailed || !strings.Contains(stderr, "read the Dex CA") {
			t.Errorf("exit code %d, stderr %q", code, stderr)
		}
	})
	t.Run("Dex not listening", func(t *testing.T) {
		startControlPlane(t)
		listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		_, port, _ := net.SplitHostPort(listener.Addr().String())
		_ = listener.Close()
		t.Setenv("ILUNE_DEX_GRPC_ADDR", net.JoinHostPort("localhost", port))
		code, stdout, stderr := runCreateAccount(t, account...)
		if code != cli.ExitFailed || stdout != "" || !strings.Contains(stderr, "Dex") {
			t.Errorf("exit code %d, stdout %q, stderr %q", code, stdout, stderr)
		}
	})
}
