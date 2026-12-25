package dexadmin

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

var errClientClosed = errors.New("the Dex client is closed")

type tlsFiles struct {
	ca, certificate, key []byte
}

func readTLSFiles(config Config) (tlsFiles, error) {
	ca, err := os.ReadFile(config.CAFile)
	if err != nil {
		return tlsFiles{}, fmt.Errorf("read the Dex CA: %w", err)
	}
	certificate, err := os.ReadFile(config.CertFile)
	if err != nil {
		return tlsFiles{}, fmt.Errorf("read Ilune's client certificate for Dex: %w", err)
	}
	key, err := os.ReadFile(config.KeyFile)
	if err != nil {
		return tlsFiles{}, fmt.Errorf("read Ilune's client key for Dex: %w", err)
	}
	return tlsFiles{ca: ca, certificate: certificate, key: key}, nil
}

func (f tlsFiles) equal(other tlsFiles) bool {
	return bytes.Equal(f.ca, other.ca) && bytes.Equal(f.certificate, other.certificate) &&
		bytes.Equal(f.key, other.key)
}

// connection is a connection to Dex and the calls that are using it.
type connection struct {
	conn  *grpc.ClientConn
	files tlsFiles
	calls sync.WaitGroup
}

// connect creates a connection with these certificate files. Nothing is sent
// until the first call.
func connect(config Config, host string, files tlsFiles) (*connection, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(files.ca) {
		return nil, fmt.Errorf("the Dex CA file %s holds no certificate", config.CAFile)
	}
	certificate, err := tls.X509KeyPair(files.certificate, files.key)
	if err != nil {
		return nil, fmt.Errorf("load Ilune's client certificate for Dex from %s and %s: %w",
			config.CertFile, config.KeyFile, err)
	}
	transport := credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: host,
		Certificates: []tls.Certificate{certificate},
	})
	conn, err := grpc.NewClient(config.Addr, grpc.WithTransportCredentials(transport))
	if err != nil {
		return nil, fmt.Errorf("connect to Dex at %s: %w", config.Addr, err)
	}
	return &connection{conn: conn, files: files}, nil
}

// reloadingConn uses the current certificate files for every call. When they
// change, it opens a new connection and closes the old one after its calls
// finish. A call fails if the files cannot be read or are not a usable
// certificate and key, for example during a renewal. It never falls back to the
// earlier certificates.
type reloadingConn struct {
	config Config
	host   string
	mu     sync.Mutex
	active *connection
	closed bool
}

// acquire returns a connection for the current files. The caller must call
// calls.Done when finished. The files are read under the lock, so that an older
// set can never replace a newer connection.
func (r *reloadingConn) acquire() (*connection, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, errClientClosed
	}
	files, err := readTLSFiles(r.config)
	if err != nil {
		return nil, err
	}
	if r.active == nil || !r.active.files.equal(files) {
		next, err := connect(r.config, r.host, files)
		if err != nil {
			return nil, err
		}
		retire(r.active)
		r.active = next
	}
	r.active.calls.Add(1)
	return r.active, nil
}

func retire(old *connection) {
	if old == nil {
		return
	}
	go func() {
		old.calls.Wait()
		_ = old.conn.Close()
	}()
}

// Invoke sends a call to Dex over the connection for the current files.
func (r *reloadingConn) Invoke(
	ctx context.Context, method string, args, reply any, opts ...grpc.CallOption,
) error {
	active, err := r.acquire()
	if err != nil {
		return err
	}
	defer active.calls.Done()
	return active.conn.Invoke(ctx, method, args, reply, opts...)
}

// Ilune makes no streaming calls to Dex.
func (*reloadingConn) NewStream(
	context.Context, *grpc.StreamDesc, string, ...grpc.CallOption,
) (grpc.ClientStream, error) {
	return nil, status.Error(codes.Unimplemented, "dexadmin makes no streaming calls to Dex")
}

// close closes the connection and refuses later calls. An old connection still
// closes when its calls finish.
func (r *reloadingConn) close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	if r.active == nil {
		return nil
	}
	err := r.active.conn.Close()
	r.active = nil
	return err
}
