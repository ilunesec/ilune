package azure

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"net"
)

type parsedCertificate struct {
	subject, issuer, signatureAlgorithm string
	altNames                            []string
	publicKey                           any
}

// parseCertificate reads a DER certificate. Go refuses some certificates that
// Key Vault holds, such as old ones with a negative serial number. For those it
// reads only the names, alternative names, signature algorithm and public key.
func parseCertificate(der []byte) (parsedCertificate, error) {
	certificate, strictErr := x509.ParseCertificate(der)
	if strictErr == nil {
		return parsedCertificate{
			subject: certificate.Subject.String(), issuer: certificate.Issuer.String(),
			signatureAlgorithm: strictSignatureName(certificate, der),
			altNames:           altNames(certificate), publicKey: certificate.PublicKey,
		}, nil
	}
	parsed, err := parseLeniently(der)
	if err != nil {
		return parsedCertificate{}, errors.Join(strictErr, err)
	}
	return parsed, nil
}

// strictSignatureName names the signature algorithm of a certificate that Go
// parsed. Go calls an algorithm it does not know "0", so Ilune reads its object
// identifier instead.
func strictSignatureName(certificate *x509.Certificate, der []byte) string {
	if certificate.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		return certificate.SignatureAlgorithm.String()
	}
	var outline certificateOutline
	if _, err := asn1.Unmarshal(der, &outline); err != nil {
		return ""
	}
	return signatureName(outline.SignatureAlgorithm.Algorithm)
}

// certificateOutline holds the parts of an X.509 certificate (RFC 5280, section
// 4.1). Fields that Ilune does not need are not parsed, so that a field Go would
// refuse does not cause a failure.
type certificateOutline struct {
	TBS                tbsOutline
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          asn1.BitString
}

type tbsOutline struct {
	Version         int `asn1:"optional,explicit,default:0,tag:0"`
	Serial          *big.Int
	Signature       pkix.AlgorithmIdentifier
	Issuer          asn1.RawValue
	Validity        asn1.RawValue
	Subject         asn1.RawValue
	PublicKey       asn1.RawValue
	IssuerUniqueID  asn1.BitString   `asn1:"optional,tag:1"`
	SubjectUniqueID asn1.BitString   `asn1:"optional,tag:2"`
	Extensions      []pkix.Extension `asn1:"optional,explicit,tag:3"`
}

// oidAltNames is the subject alternative name extension (RFC 5280, 4.2.1.6).
var oidAltNames = asn1.ObjectIdentifier{2, 5, 29, 17}

// The general name tags Ilune reads (RFC 5280, 4.2.1.6).
const (
	nameEmail = 1
	nameDNS   = 2
	nameURI   = 6
	nameIP    = 7
)

// outlineAltNames reads the email addresses, DNS names, URIs and IP addresses
// from a certificate's alternative names. An extension that cannot be read is
// an error, so that the certificate does not seem to have none.
func outlineAltNames(extensions []pkix.Extension) ([]string, error) {
	var names []string
	for _, extension := range extensions {
		if !extension.Id.Equal(oidAltNames) {
			continue
		}
		var general []asn1.RawValue
		rest, err := asn1.Unmarshal(extension.Value, &general)
		if err != nil {
			return nil, fmt.Errorf("read the alternative names: %w", err)
		}
		if len(rest) > 0 {
			return nil, errors.New("read the alternative names: data follows them")
		}
		for _, name := range general {
			text, err := generalName(name)
			if err != nil {
				return nil, err
			}
			if text != "" {
				names = append(names, text)
			}
		}
	}
	return names, nil
}

// generalName returns one alternative name, or "" for a kind Ilune does not
// record. Like Go, it refuses an IP address of the wrong length.
func generalName(name asn1.RawValue) (string, error) {
	if name.Class != asn1.ClassContextSpecific {
		return "", nil
	}
	switch name.Tag {
	case nameEmail, nameDNS, nameURI:
		return string(name.Bytes), nil
	case nameIP:
		if len(name.Bytes) != net.IPv4len && len(name.Bytes) != net.IPv6len {
			return "", fmt.Errorf("read the alternative names: an IP address of %d bytes",
				len(name.Bytes))
		}
		return net.IP(name.Bytes).String(), nil
	}
	return "", nil
}

func parseLeniently(der []byte) (parsedCertificate, error) {
	var outline certificateOutline
	rest, err := asn1.Unmarshal(der, &outline)
	if err != nil {
		return parsedCertificate{}, fmt.Errorf("read the certificate's outline: %w", err)
	}
	if len(rest) > 0 {
		return parsedCertificate{}, errors.New("data follows the certificate")
	}
	subject, err := distinguishedName(outline.TBS.Subject.FullBytes)
	if err != nil {
		return parsedCertificate{}, fmt.Errorf("read the subject: %w", err)
	}
	issuer, err := distinguishedName(outline.TBS.Issuer.FullBytes)
	if err != nil {
		return parsedCertificate{}, fmt.Errorf("read the issuer: %w", err)
	}
	altNames, err := outlineAltNames(outline.TBS.Extensions)
	if err != nil {
		return parsedCertificate{}, err
	}
	// If Go cannot read the key, leave it out but keep the names.
	publicKey, _ := x509.ParsePKIXPublicKey(outline.TBS.PublicKey.FullBytes)
	return parsedCertificate{
		subject: subject, issuer: issuer, publicKey: publicKey, altNames: altNames,
		signatureAlgorithm: signatureName(outline.SignatureAlgorithm.Algorithm),
	}, nil
}

func distinguishedName(der []byte) (string, error) {
	var sequence pkix.RDNSequence
	if _, err := asn1.Unmarshal(der, &sequence); err != nil {
		return "", err
	}
	var name pkix.Name
	name.FillFromRDNSequence(&sequence)
	return name.String(), nil
}

// signatureNames uses the same names as Go's crypto/x509, so that both parsers
// agree.
var signatureNames = map[string]string{
	"1.2.840.113549.1.1.4":  x509.MD5WithRSA.String(),
	"1.2.840.113549.1.1.5":  x509.SHA1WithRSA.String(),
	"1.3.14.3.2.29":         x509.SHA1WithRSA.String(),
	"1.2.840.113549.1.1.11": x509.SHA256WithRSA.String(),
	"1.2.840.113549.1.1.12": x509.SHA384WithRSA.String(),
	"1.2.840.113549.1.1.13": x509.SHA512WithRSA.String(),
	"1.2.840.10045.4.1":     x509.ECDSAWithSHA1.String(),
	"1.2.840.10045.4.3.2":   x509.ECDSAWithSHA256.String(),
	"1.2.840.10045.4.3.3":   x509.ECDSAWithSHA384.String(),
	"1.2.840.10045.4.3.4":   x509.ECDSAWithSHA512.String(),
	"1.3.101.112":           x509.PureEd25519.String(),
}

// signatureName returns the name of a signature algorithm, or its object
// identifier if Ilune does not know it.
func signatureName(oid asn1.ObjectIdentifier) string {
	if name, ok := signatureNames[oid.String()]; ok {
		return name
	}
	return oid.String()
}
