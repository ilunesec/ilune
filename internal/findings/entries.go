package findings

import (
	"strconv"
	"strings"

	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/record"
)

// A key smaller than this is reported as key_too_small.
const (
	minRSABits   = 2048
	minCurveBits = 256
)

// curveBits gives the size of each curve by its JOSE name. Curves that are not
// listed are not checked.
var curveBits = map[string]int{
	"P-192": 192, "P-224": 224, "P-256": 256, "P-256K": 256, "P-384": 384, "P-521": 521,
}

// weakHashes are hash functions that are too weak for signatures, spelled as in
// Go's crypto/x509 names such as SHA1-RSA.
var weakHashes = []string{"MD2", "MD5", "SHA1"}

// entryFindings checks the key and certificate of a secret-store entry. A value
// that the store did not report matches no check.
func entryFindings(c db.FindingRecordsRow) []finding {
	var found []finding
	if detail, small := keyTooSmall(c); small {
		found = append(found, newFinding(KeyTooSmall, c, detail))
	}
	if weakSignature(c.SignatureAlgorithm) {
		found = append(found, newFinding(WeakSignature, c,
			map[string]any{"signature_algorithm": c.SignatureAlgorithm}))
	}
	if c.EntryClass == string(record.ClassCertificate) &&
		c.CertificateRenewable == "true" && c.CertificateAutoRenew == "false" {
		found = append(found, newFinding(NotAutoRenewed, c, nil))
	}
	// This also applies to certificates. In Key Vault, anyone who can read a
	// certificate's secret gets its private key. A secret never has key_info.
	if c.KeyExportable == "true" {
		found = append(found, newFinding(KeyExportable, c, nil))
	}
	return found
}

func keyTooSmall(c db.FindingRecordsRow) (map[string]any, bool) {
	switch record.KeyAlgorithm(c.KeyAlgorithm) {
	case record.KeyRSA:
		return rsaTooSmall(c.KeySize)
	case record.KeyEC:
		return curveTooSmall(c.KeyCurve)
	case record.KeySymmetric:
		return nil, false
	default:
		return nil, false
	}
}

// An unknown size is not judged.
func rsaTooSmall(recorded string) (map[string]any, bool) {
	size, err := strconv.Atoi(recorded)
	if err != nil || size >= minRSABits {
		return nil, false
	}
	return map[string]any{"algorithm": string(record.KeyRSA), "size": size}, true
}

func curveTooSmall(curve string) (map[string]any, bool) {
	bits, known := curveBits[curve]
	if !known || bits >= minCurveBits {
		return nil, false
	}
	return map[string]any{"algorithm": string(record.KeyEC), "curve": curve}, true
}

// weakSignature reports whether the algorithm uses MD2, MD5 or SHA-1. An
// algorithm given only as an object identifier is not judged.
func weakSignature(algorithm string) bool {
	for _, part := range strings.Split(strings.ToUpper(algorithm), "-") {
		for _, weak := range weakHashes {
			if part == weak {
				return true
			}
		}
	}
	return false
}
