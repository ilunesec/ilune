package azure

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/ilunesec/ilune/record"
)

// ecdsaWithSHA256 is the DER of OID 1.2.840.10045.4.3.2. unassigned is
// 1.2.840.10045.4.3.9, which no signature algorithm uses.
var (
	ecdsaWithSHA256 = []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02}
	unassigned      = []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x09}
)

func selfSigned(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "unknown.example"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestUnknownSignatureAlgorithmIsNamedByItsOID(t *testing.T) {
	der := bytes.ReplaceAll(selfSigned(t), ecdsaWithSHA256, unassigned)
	if _, err := x509.ParseCertificate(der); err != nil {
		t.Fatalf("Go must still parse the certificate for this test: %v", err)
	}
	parsed, err := parseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.signatureAlgorithm != "1.2.840.10045.4.3.9" {
		t.Errorf("signature algorithm = %q, want the OID", parsed.signatureAlgorithm)
	}
}

// planned returns a policy for a P-384 key in an HSM. That is the next
// renewal's key, which may differ from the current one.
func planned() *certificatePolicy {
	policy := &certificatePolicy{}
	policy.KeyProperties.Type, policy.KeyProperties.Curve = "EC-HSM", "P-384"
	return policy
}

func TestPolicyKeyIsNotTakenForTheCurrentKey(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(8), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
	}
	edDER, err := x509.CreateCertificate(rand.Reader, template, template, edKey.Public(), edKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, cer := range map[string]string{
		"unreadable": base64.StdEncoding.EncodeToString([]byte("not a certificate")),
		"Ed25519":    base64.StdEncoding.EncodeToString(edDER),
	} {
		entry := record.SecretEntry{DisplayName: name}
		_ = describeCertificate(certificateBundle{CER: cer, Policy: planned()}, &entry)
		if entry.KeyInfo != nil {
			t.Errorf("%s: key = %+v, want none rather than the policy's", name, entry.KeyInfo)
		}
	}
}

// A negative serial number makes Go refuse the certificate.
func TestFallbackParserReadsAlternativeNames(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(0x5a), Subject: pkix.Name{CommonName: "old.example"},
		DNSNames: []string{"old.example"}, EmailAddresses: []string{"ops@old.example"},
		IPAddresses: []net.IP{net.IPv4(192, 0, 2, 1)},
		NotBefore:   time.Now(), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	// INTEGER 0x5a becomes 0xda, which is negative in two's complement.
	der = bytes.Replace(der, []byte{0x02, 0x01, 0x5a}, []byte{0x02, 0x01, 0xda}, 1)
	if _, err := x509.ParseCertificate(der); err == nil {
		t.Fatal("Go accepted the certificate; the test needs one it refuses")
	}
	parsed, err := parseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"old.example", "ops@old.example", "192.0.2.1"}
	if !slices.Equal(parsed.altNames, want) || parsed.subject != "CN=old.example" {
		t.Errorf("parsed = %+v, want alternative names %v", parsed, want)
	}
}

func TestMalformedAlternativeNamesAreAnError(t *testing.T) {
	for name, value := range map[string][]byte{
		"truncated": {0x30, 0x05, 0x82},
		// A DNS name "a", then a byte after the sequence.
		"trailing data": {0x30, 0x03, 0x82, 0x01, 'a', 0x00},
		// An IP address of three bytes.
		"short IP": {0x30, 0x05, 0x87, 0x03, 192, 0, 2},
	} {
		extensions := []pkix.Extension{{Id: oidAltNames, Value: value}}
		if names, err := outlineAltNames(extensions); err == nil {
			t.Errorf("%s: names = %v, want an error", name, names)
		}
	}
}
