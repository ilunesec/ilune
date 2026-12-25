package scanconfig

import (
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// If the system's certificates cannot be loaded, the source must fail.
// Otherwise it would silently trust only its own CA.
func TestCAFileNeedsTheSystemCertificates(t *testing.T) {
	failing := func() (*x509.CertPool, error) { return nil, errors.New("no system roots") }
	original := systemCertPool
	systemCertPool = failing
	t.Cleanup(func() { systemCertPool = original })
	path := filepath.Join(t.TempDir(), "ca.pem")
	pem := "-----BEGIN CERTIFICATE-----\nMA==\n-----END CERTIFICATE-----\n"
	if err := os.WriteFile(path, []byte(pem), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRoots(path); err == nil || !strings.Contains(err.Error(), "system certificates") {
		t.Errorf("loadRoots error = %v, want one about the system certificates", err)
	}
}
