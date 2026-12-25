package dexadmin

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"maps"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func generate(t *testing.T, now time.Time) string {
	t.Helper()
	dir := t.TempDir()
	if _, err := GenerateCertificates(dir, "dex", now); err != nil {
		t.Fatal(err)
	}
	return dir
}

func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Clean(filepath.Join(dir, entry.Name())))
		if err != nil {
			t.Fatal(err)
		}
		files[entry.Name()] = string(data)
	}
	return files
}

func copyFile(t *testing.T, from, to, name string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Clean(filepath.Join(from, name)))
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(to)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := root.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func requireUsableSet(t *testing.T, dir, dexHost string) {
	t.Helper()
	files, err := readSet(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifySet(files, dexHost); err != nil {
		t.Errorf("the set does not fit together: %v", err)
	}
	for name := range snapshot(t, dir) {
		if strings.HasSuffix(name, ".tmp") {
			t.Errorf("temporary file %s was left behind", name)
		}
	}
	requireHandshake(t, files, dexHost)
}

// requireHandshake checks that the certificates work for a real mutual TLS
// connection. It uses only crypto/tls, not Ilune's own check.
func requireHandshake(t *testing.T, files map[string][]byte, dexHost string) {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(files[CAFile]) {
		t.Fatalf("%s holds no certificate", CAFile)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{
			loadPair(t, files, DexCertFile, DexKeyFile),
		},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- serveHandshake(ctx, listener) }()
	dialer := &tls.Dialer{Config: &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: dexHost,
		Certificates: []tls.Certificate{loadPair(t, files, ClientCertFile, ClientKeyFile)},
	}}
	conn, err := dialer.DialContext(ctx, "tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("Ilune's handshake with Dex at %s: %v", dexHost, err)
	}
	defer func() { _ = conn.Close() }()
	// In TLS 1.3 the client finishes before the server checks its certificate,
	// so only the server's result counts.
	if err := <-served; err != nil {
		t.Fatalf("Dex's handshake with Ilune: %v", err)
	}
}

func serveHandshake(ctx context.Context, listener net.Listener) error {
	conn, err := listener.Accept()
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	server, ok := conn.(*tls.Conn)
	if !ok {
		return errors.New("the listener did not return a TLS connection")
	}
	return server.HandshakeContext(ctx)
}

func loadPair(t *testing.T, files map[string][]byte, certificate, key string) tls.Certificate {
	t.Helper()
	pair, err := tls.X509KeyPair(files[certificate], files[key])
	if err != nil {
		t.Fatalf("load %s with %s: %v", certificate, key, err)
	}
	return pair
}

func TestAMixedSetIsRenewedOnlyWhenIluneMadeIt(t *testing.T) {
	now := time.Now()
	cases := map[string]func(t *testing.T, dir, other string){
		"swapped key": func(t *testing.T, dir, other string) {
			t.Helper()
			copyFile(t, other, dir, DexKeyFile)
		},
		"leaf from another CA": func(t *testing.T, dir, other string) {
			t.Helper()
			copyFile(t, other, dir, ClientCertFile)
			copyFile(t, other, dir, ClientKeyFile)
		},
		"CA from another set": func(t *testing.T, dir, other string) {
			t.Helper()
			copyFile(t, other, dir, CAFile)
		},
		"malformed certificate": func(t *testing.T, dir, _ string) {
			t.Helper()
			if err := os.WriteFile(filepath.Join(dir, DexCertFile), []byte("not PEM"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"malformed CA": func(t *testing.T, dir, _ string) {
			t.Helper()
			if err := os.WriteFile(filepath.Join(dir, CAFile), []byte("not PEM"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, mix := range cases {
		t.Run(name, func(t *testing.T) {
			dir, other := generate(t, now), generate(t, now)
			mix(t, dir, other)
			reason, err := GenerateCertificates(dir, "dex", now)
			if err != nil || !strings.Contains(reason, "no longer fit together") {
				t.Fatalf("Ilune's mixed set = %q, %v; want a new set because it does not fit",
					reason, err)
			}
			requireUsableSet(t, dir, "dex")

			dir = generate(t, now)
			if err := os.Remove(filepath.Join(dir, markerFile)); err != nil {
				t.Fatal(err)
			}
			mix(t, dir, other)
			before := snapshot(t, dir)
			reason, err = GenerateCertificates(dir, "dex", now)
			if err != nil || reason != "" || !maps.Equal(before, snapshot(t, dir)) {
				t.Errorf("operator's mixed set = %q, %v; want it left as it is", reason, err)
			}
		})
	}
}

func TestARenewedSetKeepsItsModes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no permission bits")
	}
	dir := generate(t, time.Now().Add(-leafLifetime))
	if reason, err := GenerateCertificates(dir, "dex", time.Now()); err != nil || reason == "" {
		t.Fatalf("expired set = %q, %v; want a new set", reason, err)
	}
	for _, name := range certificateFiles {
		want := os.FileMode(certMode)
		if name == DexKeyFile || name == ClientKeyFile {
			want = keyMode
		}
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || info.Mode().Perm() != want {
			t.Errorf("%s mode = %v, %v; want %v", name, info.Mode().Perm(), err, want)
		}
	}
}

func TestAFailedRenewalKeepsTheCurrentSet(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a folder its owner cannot write to")
	}
	dir := generate(t, time.Now().Add(-leafLifetime))
	before := snapshot(t, dir)
	readOnly(t, dir)
	if reason, err := GenerateCertificates(dir, "dex", time.Now()); err == nil || reason != "" {
		t.Fatalf("renewing into a read-only folder = %q, %v; want an error and no reason, "+
			"since nothing changed", reason, err)
	}
	if after := snapshot(t, dir); !maps.Equal(before, after) {
		t.Errorf("files changed: before %v, after %v", keys(before), keys(after))
	}

	empty := t.TempDir()
	readOnly(t, empty)
	if _, err := GenerateCertificates(empty, "dex", time.Now()); err == nil {
		t.Fatal("creating a set in a read-only folder succeeded")
	}
	if files := snapshot(t, empty); len(files) != 0 {
		t.Errorf("a failed first run left %v", keys(files))
	}
}

// readOnly makes dir read-only until the test ends.
func readOnly(t *testing.T, dir string) {
	t.Helper()
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	writable := info.Mode().Perm()
	if err := os.Chmod(dir, writable&^0o222); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(dir, writable); err != nil {
			t.Error(err)
		}
	})
}

func keys(files map[string]string) []string {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	return names
}

func TestAnInterruptedRenewalIsRepairedByTheNextRun(t *testing.T) {
	now := time.Now()
	dir := generate(t, now)
	if err := os.Remove(filepath.Join(dir, markerFile)); err != nil {
		t.Fatal(err)
	}
	files, err := encodeSet("dex", now)
	if err != nil {
		t.Fatal(err)
	}
	staged, err := stageAll(dir, files)
	if err != nil {
		t.Fatal(err)
	}
	// Make the third move fail, as if the run had stopped there.
	if err := os.Remove(staged[2].temporary); err != nil {
		t.Fatal(err)
	}
	if moved, err := publish(dir, staged); err == nil || moved != 2 {
		t.Fatalf("publishing with a missing third file = %d moved, %v; want 2 and an error",
			moved, err)
	}
	if err := discard(staged); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, markerFile)); err != nil {
		t.Fatalf("the marker was not written before the certificates: %v", err)
	}
	set, err := readSet(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifySet(set, "dex"); err == nil {
		t.Fatal("the interrupted set still fits together, so this test checks nothing")
	}
	if reason, err := GenerateCertificates(dir, "dex", now); err != nil || reason == "" {
		t.Fatalf("next run = %q, %v; want a new set", reason, err)
	}
	requireUsableSet(t, dir, "dex")
}

// The next run must not treat the incomplete set as an operator's.
func TestAnInterruptedFirstRunIsRepairedByTheNextRun(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	files, err := encodeSet("dex", now)
	if err != nil {
		t.Fatal(err)
	}
	staged, err := stageAll(dir, files)
	if err != nil {
		t.Fatal(err)
	}
	// Make the third move fail, before any cleanup.
	if err := os.Remove(staged[2].temporary); err != nil {
		t.Fatal(err)
	}
	if _, err := publish(dir, staged); err == nil {
		t.Fatal("publishing with a missing file succeeded")
	}
	present, err := countPresent(dir)
	if err != nil || present != 2 {
		t.Fatalf("after the stop %d files, %v; want 2, so this test checks a partial set",
			present, err)
	}
	// Other leftovers.
	for _, name := range []string{
		markerFile + "." + stagedTag + "123.tmp", DexKeyFile + "." + stagedTag + "4.tmp",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("left"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	reason, err := GenerateCertificates(dir, "dex", now)
	if err != nil || !strings.Contains(reason, "stopped part-way") {
		t.Fatalf("next run = %q, %v; want a new set because the last run stopped", reason, err)
	}
	requireUsableSet(t, dir, "dex")
}

func TestANewDexHostRenewsIlunesSet(t *testing.T) {
	now := time.Now()
	dir := generate(t, now)
	reason, err := GenerateCertificates(dir, "dex-internal", now)
	if err != nil || reason == "" {
		t.Errorf("new Dex host = %q, %v; want a new set", reason, err)
	}
	requireUsableSet(t, dir, "dex-internal")
	if reason, err := GenerateCertificates(dir, "dex-internal", now); err != nil || reason != "" {
		t.Errorf("same host again = %q, %v; want the set kept", reason, err)
	}
}

// Otherwise the certificates would be replaced on every start.
func TestAnIPDexHostKeepsItsSet(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	if _, err := GenerateCertificates(dir, "10.0.0.5", now); err != nil {
		t.Fatal(err)
	}
	requireUsableSet(t, dir, "10.0.0.5")
	if reason, err := GenerateCertificates(dir, "10.0.0.5", now); err != nil || reason != "" {
		t.Errorf("same IP again = %q, %v; want the set kept", reason, err)
	}
}

func TestAClockSetBackKeepsTheSet(t *testing.T) {
	now := time.Now()
	dir := generate(t, now)
	before := snapshot(t, dir)
	reason, err := GenerateCertificates(dir, "dex", now.Add(-3*time.Hour))
	if err != nil || reason != "" || !maps.Equal(before, snapshot(t, dir)) {
		t.Errorf("three hours earlier = %q, %v; want the set kept", reason, err)
	}
}

func TestARenewalKeepsOtherFiles(t *testing.T) {
	dir := generate(t, time.Now().Add(-leafLifetime))
	others := []string{
		DexKeyFile + ".backup.tmp", DexKeyFile + ".20261112.tmp", "notes.tmp", CAFile + ".old",
	}
	for _, name := range others {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("mine"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if reason, err := GenerateCertificates(dir, "dex", time.Now()); err != nil || reason == "" {
		t.Fatalf("expired set = %q, %v; want a new set", reason, err)
	}
	for _, name := range others {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s was removed: %v", name, err)
		}
	}
}
