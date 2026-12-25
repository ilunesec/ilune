package dexadmin_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/dexidp/dex/api/v2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/ilunesec/ilune/internal/dexadmin"
)

// trackingListener keeps its connections, so that a test can drop them like a
// Dex restart would.
type trackingListener struct {
	net.Listener
	mu    sync.Mutex
	conns []net.Conn
}

func (l *trackingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.mu.Lock()
		l.conns = append(l.conns, conn)
		l.mu.Unlock()
	}
	return conn, err
}

func (l *trackingListener) drop() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, conn := range l.conns {
		_ = conn.Close()
	}
	l.conns = nil
}

// startReloadingDex runs a fake Dex that reads the certificates again for each
// connection, like Dex. The returned function drops all connections.
func startReloadingDex(t *testing.T, dir string) (*fakeDex, string, func()) {
	t.Helper()
	config := &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return dexTLSConfig(dir)
		},
	}
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(config)))
	fake := &fakeDex{
		passwords: map[string]*api.Password{}, connectors: map[string]*api.Connector{},
	}
	api.RegisterDexServer(server, fake)
	listeners, port := listenOnLoopbacks(t)
	for _, listener := range listeners {
		go func() { _ = server.Serve(listener) }()
	}
	t.Cleanup(server.Stop)
	drop := func() {
		for _, listener := range listeners {
			listener.drop()
		}
	}
	return fake, net.JoinHostPort("localhost", port), drop
}

// "localhost" can resolve to ::1 or 127.0.0.1. The fake must listen on both, or
// the client reports a refused connection instead of the error the test
// expects.
func listenOnLoopbacks(t *testing.T) ([]*trackingListener, string) {
	t.Helper()
	var config net.ListenConfig
	for range 10 {
		ipv4, err := config.Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		_, port, _ := net.SplitHostPort(ipv4.Addr().String())
		listeners := []*trackingListener{{Listener: ipv4}}
		ipv6, err := config.Listen(context.Background(), "tcp", net.JoinHostPort("::1", port))
		switch {
		case err == nil:
			return append(listeners, &trackingListener{Listener: ipv6}), port
		case errors.Is(err, syscall.EADDRINUSE):
			// Another process uses this port on ::1.
			_ = ipv4.Close()
		default:
			// This machine has no IPv6 loopback.
			return listeners, port
		}
	}
	t.Fatal("no port free on both loopback addresses after 10 tries")
	return nil, ""
}

func dexTLSConfig(dir string) (*tls.Config, error) {
	certificate, err := tls.LoadX509KeyPair(filepath.Join(dir, dexadmin.DexCertFile),
		filepath.Join(dir, dexadmin.DexKeyFile))
	if err != nil {
		return nil, err
	}
	ca, err := os.ReadFile(filepath.Clean(filepath.Join(dir, dexadmin.CAFile)))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("the CA file holds no certificate")
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
	}, nil
}

// renew replaces the certificates with new ones from a new CA.
func renew(t *testing.T, dir string) {
	t.Helper()
	err := os.Remove(filepath.Join(dir, dexadmin.ClientKeyFile))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if reason, err := dexadmin.GenerateCertificates(dir, "localhost", time.Now()); err != nil ||
		reason == "" {
		t.Fatalf("renew = %q, %v; want a new set", reason, err)
	}
}

func (f *fakeDex) hasAccount(email string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.passwords[email]
	return ok
}

// hangLimit is only for calls that hang. It is much longer than a slow machine
// needs.
const hangLimit = 30 * time.Second

func create(t *testing.T, client *dexadmin.Client, name string) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), hangLimit)
	defer cancel()
	_, _, err := client.Create(ctx, name+"@example.test", name)
	return err
}

// The new certificates are used even if Dex drops the old connection.
func TestARenewedSetIsUsedWithoutARestart(t *testing.T) {
	dir := certificates(t)
	fake, addr, drop := startReloadingDex(t, dir)
	client := dial(t, dir, addr)
	if err := create(t, client, "carol"); err != nil {
		t.Fatalf("before the renewal: %v", err)
	}
	renew(t, dir)
	drop()
	if err := create(t, client, "dave"); err != nil {
		t.Fatalf("after the renewal: %v", err)
	}
	if !fake.hasAccount("dave@example.test") {
		t.Error("Dex did not get the account created after the renewal")
	}
}

// A call must never use the earlier certificates.
func TestBrokenFilesFailTheCallUntilAGoodSetReturns(t *testing.T) {
	cases := map[string]struct {
		breakSet func(t *testing.T, dir string)
		want     string
	}{
		"key missing": {want: "read Ilune's client key", breakSet: func(t *testing.T, dir string) {
			t.Helper()
			if err := os.Remove(filepath.Join(dir, dexadmin.ClientKeyFile)); err != nil {
				t.Fatal(err)
			}
		}},
		"key half-written": {want: "client certificate", breakSet: func(t *testing.T, dir string) {
			t.Helper()
			key := read(t, dir, dexadmin.ClientKeyFile)
			if err := os.WriteFile(filepath.Join(dir, dexadmin.ClientKeyFile),
				[]byte(key[:len(key)/2]), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		"CA empty": {want: "holds no certificate", breakSet: func(t *testing.T, dir string) {
			t.Helper()
			if err := os.WriteFile(filepath.Join(dir, dexadmin.CAFile), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		"CA from a new set": {want: "certificate", breakSet: func(t *testing.T, dir string) {
			t.Helper()
			other := certificates(t)
			if err := os.WriteFile(filepath.Join(dir, dexadmin.CAFile),
				[]byte(read(t, other, dexadmin.CAFile)), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := certificates(t)
			fake, addr, _ := startReloadingDex(t, dir)
			client := dial(t, dir, addr)
			if err := create(t, client, "carol"); err != nil {
				t.Fatalf("before the files broke: %v", err)
			}
			c.breakSet(t, dir)
			err := create(t, client, "mallory")
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("call with broken files = %v; want an error saying %q", err, c.want)
			}
			if fake.hasAccount("mallory@example.test") {
				t.Fatal("the call reached Dex with the set it used before")
			}
			renew(t, dir)
			if err := create(t, client, "dave"); err != nil {
				t.Fatalf("after a good set returned: %v", err)
			}
		})
	}
}

func TestAClosedClientRefusesCalls(t *testing.T) {
	dir := certificates(t)
	_, addr, _ := startReloadingDex(t, dir)
	client := dial(t, dir, addr)
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, dexadmin.ClientKeyFile)); err != nil {
		t.Fatal(err)
	}
	if err := create(t, client, "carol"); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Errorf("call after Close = %v; want an error saying the client is closed", err)
	}
}

// A call in progress finishes on its old connection.
func TestACallInFlightOutlivesARenewal(t *testing.T) {
	dir := certificates(t)
	fake, addr, _ := startReloadingDex(t, dir)
	client := dial(t, dir, addr)
	hold, entered := make(chan struct{}), make(chan struct{})
	fake.mu.Lock()
	fake.hold, fake.entered = hold, entered
	fake.mu.Unlock()
	inFlight := make(chan error, 1)
	go func() { inFlight <- create(t, client, "carol") }()
	select {
	case <-entered:
	case err := <-inFlight:
		t.Fatalf("the first call ended before it reached Dex: %v", err)
	}
	renew(t, dir)
	if err := create(t, client, "dave"); err != nil {
		t.Fatalf("a call after the renewal: %v", err)
	}
	close(hold)
	if err := <-inFlight; err != nil {
		t.Errorf("the call in flight during the renewal: %v", err)
	}
}
