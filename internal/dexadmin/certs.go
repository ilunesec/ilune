package dexadmin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Files in the certificate folder. The CA's private key is never written there.
// Both containers can read the folder, and with that key either one could issue
// certificates. A renewal creates a new CA instead.
const (
	CAFile         = "ca.crt"
	DexCertFile    = "dex.crt"
	DexKeyFile     = "dex.key"
	ClientCertFile = "ilune.crt"
	ClientKeyFile  = "ilune.key"
	// markerFile shows that Ilune created the certificates, so it may renew
	// them. Certificates that an operator provides have no marker and are never
	// replaced.
	markerFile = "ilune-generated"
)

const (
	caLifetime   = 10 * 365 * 24 * time.Hour
	leafLifetime = 2 * 365 * 24 * time.Hour
	// A generated certificate is replaced at the first start within renewBefore
	// of its expiry.
	renewBefore = 30 * 24 * time.Hour
	// Dex reads its private key through the group of the user that created it.
	keyMode  = 0o640
	certMode = 0o644
	dirMode  = 0o750
)

// certificateFiles are all the files that the certificate folder must have.
var certificateFiles = []string{
	CAFile, DexCertFile, DexKeyFile, ClientCertFile, ClientKeyFile,
}

// ErrPartialCertificates means that only some certificate files exist. Creating
// the rest would mix two certificate authorities.
var ErrPartialCertificates = errors.New("some certificate files exist and some do not")

// GenerateCertificates creates the certificates for the link between Ilune and
// Dex in dir. They are a CA, a certificate for Dex at dexHost and a client
// certificate for Ilune.
//
// If all files exist, they are kept. The exception is a set that Ilune created
// which expires within renewBefore or no longer fits together. It is replaced.
// Certificates that an operator provides are never replaced. If only some files
// exist, this fails, unless an earlier run by Ilune was interrupted.
//
// reason says why new files were written, and is "" if none were. If there is
// an error, reason is set only if files may have changed. It fails with
// ErrLocked if another run is using dir.
func GenerateCertificates(dir, dexHost string, now time.Time) (reason string, err error) {
	unlock, err := lockDir(dir)
	if err != nil {
		return "", err
	}
	defer func() {
		if unlockErr := unlock(); unlockErr != nil {
			err = errors.Join(err, fmt.Errorf("release the lock on %s: %w", dir, unlockErr))
		}
	}()
	return generateLocked(dir, dexHost, now)
}

func generateLocked(dir, dexHost string, now time.Time) (string, error) {
	reason, err := whyWrite(dir, dexHost, now)
	if err != nil || reason == "" {
		return "", err
	}
	changed, err := writeSet(dir, dexHost, now)
	if err != nil && !changed {
		return "", err
	}
	return reason, err
}

// whyWrite returns why dir needs new certificates, or "" if it does not.
func whyWrite(dir, dexHost string, now time.Time) (string, error) {
	present, err := countPresent(dir)
	if err != nil {
		return "", err
	}
	switch present {
	case 0:
		return "there were none", nil
	case len(certificateFiles):
		return dueForRenewal(dir, dexHost, now)
	default:
		return partialSet(dir)
	}
}

// partialSet handles a folder with only some of the files. If Ilune created
// them, a run was interrupted and they are replaced. If an operator provided
// them, it is an error.
func partialSet(dir string) (string, error) {
	marked, err := hasMarker(dir)
	if err != nil {
		return "", err
	}
	if !marked {
		return "", fmt.Errorf("%w in %s: remove them all to create new ones, or supply "+
			"every one of %v", ErrPartialCertificates, dir, certificateFiles)
	}
	return "some were missing: a run that created them stopped part-way", nil
}

// dueForRenewal returns why certificates that Ilune created need replacing, or
// "" if they do not. They are replaced if they expire soon or no longer fit
// together, which an interrupted renewal can cause.
func dueForRenewal(dir, dexHost string, now time.Time) (string, error) {
	generated, err := hasMarker(dir)
	if err != nil || !generated {
		return "", err
	}
	files, err := readSet(dir)
	if err != nil {
		return "", err
	}
	certificates, err := verifySet(files, dexHost)
	if err != nil {
		return fmt.Sprintf("they no longer fit together: %v", err), nil
	}
	for _, certificate := range certificates {
		if now.Add(renewBefore).After(certificate.NotAfter) {
			return fmt.Sprintf("they expire within %d days", int(renewBefore.Hours()/24)), nil
		}
	}
	return "", nil
}

func hasMarker(dir string) (bool, error) {
	_, err := os.Stat(filepath.Join(dir, markerFile))
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, fmt.Errorf("check %s: %w", markerFile, err)
}

func readSet(dir string) (map[string][]byte, error) {
	files := make(map[string][]byte, len(certificateFiles))
	for _, name := range certificateFiles {
		path := filepath.Join(dir, name)
		data, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", path, err)
		}
		files[name] = data
	}
	return files, nil
}

// leafPair describes one of the two certificates signed by the CA. host is
// empty if the certificate needs no host name.
type leafPair struct {
	certificate, key string
	usage            x509.ExtKeyUsage
	host             string
}

// verifySet checks that each key matches its certificate, that both
// certificates are signed by the CA for their use, and that Dex's is for
// dexHost. The chain is checked at the time each certificate starts, so a clock
// that was set back does not matter. Expiry is checked elsewhere.
func verifySet(files map[string][]byte, dexHost string) ([]*x509.Certificate, error) {
	ca, err := parseCertificate(files[CAFile])
	if err != nil {
		return nil, fmt.Errorf("%s: %w", CAFile, err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	certificates := []*x509.Certificate{ca}
	for _, leaf := range []leafPair{
		{DexCertFile, DexKeyFile, x509.ExtKeyUsageServerAuth, dexHost},
		{ClientCertFile, ClientKeyFile, x509.ExtKeyUsageClientAuth, ""},
	} {
		pair, err := tls.X509KeyPair(files[leaf.certificate], files[leaf.key])
		if err != nil {
			return nil, fmt.Errorf("%s with %s: %w", leaf.certificate, leaf.key, err)
		}
		options := x509.VerifyOptions{
			Roots: roots, CurrentTime: pair.Leaf.NotBefore, DNSName: leaf.host,
			KeyUsages: []x509.ExtKeyUsage{leaf.usage},
		}
		if _, err := pair.Leaf.Verify(options); err != nil {
			return nil, fmt.Errorf("%s: %w", leaf.certificate, err)
		}
		certificates = append(certificates, pair.Leaf)
	}
	return certificates, nil
}

func parseCertificate(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("holds no PEM certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

// writeSet writes new certificates and the marker, so that an interrupted run
// can be repaired:
//
//   - All files are written next to their destination before any is
//     replaced. A failure up to then leaves the current files as they are.
//   - The marker is written first. With it, the next run can replace a set
//     that is incomplete or does not fit together. Without it, a complete
//     set would never be renewed.
//
// The folder is made readable by its group, because Dex watches it to reload
// its certificates. changed is false if no file was moved into place.
func writeSet(dir, dexHost string, now time.Time) (bool, error) {
	if err := removeLeftovers(dir); err != nil {
		return false, err
	}
	files, err := encodeSet(dexHost, now)
	if err != nil {
		return false, err
	}
	staged, err := stageAll(dir, files)
	if err != nil {
		return false, err
	}
	if moved, err := publish(dir, staged); err != nil {
		return moved > 0, errors.Join(err, discard(staged))
	}
	//nolint:gosec // G302: the group must be able to open the folder.
	if err := os.Chmod(dir, dirMode); err != nil {
		return true, fmt.Errorf("let the group read %s: %w", dir, err)
	}
	return true, nil
}

// removeLeftovers deletes temporary files from an interrupted run. They can
// contain private keys.
func removeLeftovers(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("list %s: %w", dir, err)
	}
	for _, entry := range entries {
		if !isTemporary(entry.Name()) {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("remove the leftover %s: %w", path, err)
		}
	}
	return nil
}

// stagedTag is part of the name of each temporary file, so that an operator's
// files, such as a backup, are not mistaken for them.
const stagedTag = "ilune-"

// leftoverStems are the files that can have temporary copies left behind.
var leftoverStems = append([]string{markerFile}, certificateFiles...)

// isTemporary reports whether Ilune created name as a temporary file.
func isTemporary(name string) bool {
	for _, file := range leftoverStems {
		rest, ok := strings.CutPrefix(name, file+".")
		if ok && strings.HasPrefix(rest, stagedTag) && strings.HasSuffix(rest, ".tmp") {
			return true
		}
	}
	return false
}

type newFile struct {
	data []byte
	mode os.FileMode
}

// stagedFile is a temporary file waiting to replace path.
type stagedFile struct {
	temporary, path string
}

func encodeSet(dexHost string, now time.Time) (map[string]newFile, error) {
	set, err := issueSet(dexHost, now)
	if err != nil {
		return nil, err
	}
	files := make(map[string]newFile, len(certificateFiles))
	for name, certificate := range set.certificates {
		files[name] = newFile{pem.EncodeToMemory(certificateBlock(certificate)), certMode}
	}
	for name, key := range set.keys {
		block, err := keyBlock(key)
		if err != nil {
			return nil, err
		}
		files[name] = newFile{pem.EncodeToMemory(block), keyMode}
	}
	return files, nil
}

// stageAll writes each file to a temporary file next to its destination. If one
// fails, it removes them all.
func stageAll(dir string, files map[string]newFile) ([]stagedFile, error) {
	staged := make([]stagedFile, 0, len(certificateFiles))
	for _, name := range certificateFiles {
		file, err := stage(dir, name, files[name])
		if err != nil {
			return nil, errors.Join(err, discard(staged))
		}
		staged = append(staged, file)
	}
	return staged, nil
}

// publish writes the marker, then moves the temporary files into place. It
// returns how many were moved.
func publish(dir string, staged []stagedFile) (int, error) {
	if err := writeMarker(dir); err != nil {
		return 0, err
	}
	for moved, file := range staged {
		if err := os.Rename(file.temporary, file.path); err != nil {
			return moved, fmt.Errorf("move %s into place: %w", file.path, err)
		}
	}
	return len(staged), syncDir(dir)
}

// writeMarker writes the marker and syncs the folder. The marker must be on
// disk before the certificates.
func writeMarker(dir string) error {
	marker := newFile{[]byte("Created by ilune-server dex-certs, which renews these certificates " +
		"before they expire. Delete this file to keep them as they are.\n"), certMode}
	file, err := stage(dir, markerFile, marker)
	if err != nil {
		return err
	}
	if err := os.Rename(file.temporary, file.path); err != nil {
		return errors.Join(fmt.Errorf("move %s into place: %w", file.path, err), discard(
			[]stagedFile{file}))
	}
	return syncDir(dir)
}

func stage(dir, name string, content newFile) (stagedFile, error) {
	path := filepath.Join(dir, name)
	temporary, err := os.CreateTemp(dir, name+"."+stagedTag+"*.tmp")
	if err != nil {
		return stagedFile{}, fmt.Errorf("create a temporary file for %s: %w", path, err)
	}
	staged := stagedFile{temporary: temporary.Name(), path: path}
	err = writeAndClose(temporary, content)
	if err != nil {
		return stagedFile{}, errors.Join(fmt.Errorf("write %s: %w", path, err),
			discard([]stagedFile{staged}))
	}
	return staged, nil
}

func writeAndClose(file *os.File, content newFile) error {
	err := file.Chmod(content.mode)
	if err == nil {
		_, err = file.Write(content.data)
	}
	if err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}

func discard(staged []stagedFile) error {
	var errs []error
	for _, file := range staged {
		err := os.Remove(file.temporary)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove the temporary file %s: %w", file.temporary, err))
		}
	}
	return errors.Join(errs...)
}

// syncDir makes sure that renames in the folder survive a power failure.
// Windows cannot sync a folder.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	folder, err := os.Open(filepath.Clean(dir))
	if err != nil {
		return fmt.Errorf("open %s to sync it: %w", dir, err)
	}
	err = folder.Sync()
	if err != nil {
		err = fmt.Errorf("sync %s: %w", dir, err)
	}
	return errors.Join(err, folder.Close())
}

// issuedSet is a new CA and the two certificates it signed, with their keys.
// The CA's key is not kept.
type issuedSet struct {
	certificates map[string]*x509.Certificate
	keys         map[string]*ecdsa.PrivateKey
}

func issueSet(dexHost string, now time.Time) (issuedSet, error) {
	ca, caKey, err := issue(certificateRequest{name: "Ilune to Dex CA", ca: true, now: now})
	if err != nil {
		return issuedSet{}, err
	}
	dex, dexKey, err := issue(certificateRequest{
		name: dexHost, dnsName: dexHost, usage: x509.ExtKeyUsageServerAuth,
		parent: ca, parentKey: caKey, now: now,
	})
	if err != nil {
		return issuedSet{}, err
	}
	client, clientKey, err := issue(certificateRequest{
		name: "ilune", usage: x509.ExtKeyUsageClientAuth, parent: ca, parentKey: caKey, now: now,
	})
	if err != nil {
		return issuedSet{}, err
	}
	return issuedSet{
		certificates: map[string]*x509.Certificate{
			CAFile: ca, DexCertFile: dex, ClientCertFile: client,
		},
		keys: map[string]*ecdsa.PrivateKey{
			DexKeyFile: dexKey, ClientKeyFile: clientKey,
		},
	}, nil
}

type certificateRequest struct {
	name, dnsName string
	ca            bool
	usage         x509.ExtKeyUsage
	parent        *x509.Certificate
	parentKey     *ecdsa.PrivateKey
	now           time.Time
}

// issue creates a key and certificate. The CA signs its own.
func issue(request certificateRequest) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate a key for %s: %w", request.name, err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, fmt.Errorf("generate a serial number: %w", err)
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: request.name},
		NotBefore:    request.now.Add(-time.Hour),
		NotAfter:     request.now.Add(leafLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	// Go matches an IP address only against a certificate's IP addresses.
	if ip := net.ParseIP(request.dnsName); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else if request.dnsName != "" {
		template.DNSNames = []string{request.dnsName}
	}
	parent, parentKey := request.parent, request.parentKey
	if request.ca {
		template.NotAfter = request.now.Add(caLifetime)
		template.IsCA, template.BasicConstraintsValid = true, true
		template.MaxPathLenZero = true
		template.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		parent, parentKey = template, key
	} else {
		template.ExtKeyUsage = []x509.ExtKeyUsage{request.usage}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
	if err != nil {
		return nil, nil, fmt.Errorf("create the certificate for %s: %w", request.name, err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("read back the certificate for %s: %w", request.name, err)
	}
	return certificate, key, nil
}

func certificateBlock(certificate *x509.Certificate) *pem.Block {
	return &pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw}
}

func keyBlock(key *ecdsa.PrivateKey) (*pem.Block, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("encode a private key: %w", err)
	}
	return &pem.Block{Type: "PRIVATE KEY", Bytes: der}, nil
}

func countPresent(dir string) (int, error) {
	present := 0
	for _, name := range certificateFiles {
		_, err := os.Stat(filepath.Join(dir, name))
		switch {
		case err == nil:
			present++
		case !errors.Is(err, os.ErrNotExist):
			return 0, fmt.Errorf("check %s: %w", name, err)
		}
	}
	return present, nil
}
