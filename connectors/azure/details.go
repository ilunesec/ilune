package azure

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strings"

	"github.com/ilunesec/ilune/record"
	"github.com/ilunesec/ilune/sdk/fetch"
)

var errBadCertificate = errors.New("unreadable certificate")

// detailsMissing reports whether an error only means that the details are
// missing: Ilune may list but not get them, the entry was deleted after the
// list, or its certificate cannot be read. Other errors, such as a server error
// after all retries, count as read errors.
func detailsMissing(err error) bool {
	return errors.Is(err, errBadCertificate) ||
		fetch.HasStatus(err, http.StatusForbidden, http.StatusNotFound)
}

// keyBundle is the answer to GET /keys/{name}. It never includes private key
// material, and there is no field that could hold it.
type keyBundle struct {
	Key struct {
		Type    string   `json:"kty"`
		Ops     []string `json:"key_ops"`
		Modulus string   `json:"n"`
		Curve   string   `json:"crv"`
	} `json:"key"`
	Attributes struct {
		Exportable *bool `json:"exportable"`
	} `json:"attributes"`
}

// certificateBundle is the answer to GET /certificates/{name}: the public
// certificate and its policy.
type certificateBundle struct {
	CER    string             `json:"cer"`
	Policy *certificatePolicy `json:"policy"`
}

type certificatePolicy struct {
	KeyProperties struct {
		Exportable *bool  `json:"exportable"`
		Type       string `json:"kty"`
		Size       int    `json:"key_size"`
		Curve      string `json:"crv"`
	} `json:"key_props"`
	LifetimeActions []struct {
		Action struct {
			Type string `json:"action_type"`
		} `json:"action"`
	} `json:"lifetime_actions"`
	// Issuer is "Self", "Unknown" for a CA that Key Vault does not work with,
	// or the name of a partner CA's issuer.
	Issuer struct {
		Name string `json:"name"`
	} `json:"issuer"`
}

// unknownIssuer is a CA that Key Vault does not work with. Only that CA can
// renew the certificate.
const unknownIssuer = "Unknown"

// details adds what Key Vault says publicly about a key or certificate. Secrets
// have no details. It returns any read error, so that the caller can still
// record the entry.
func (s *scan) details(host string, c collection, name string, entry *record.SecretEntry) error {
	switch c.class {
	case record.ClassKey:
		var bundle keyBundle
		if err := s.getItem(host, c, name, &bundle); err != nil {
			return err
		}
		entry.KeyInfo = keyInfo(bundle.Key.Type, bundle.Key.Modulus, bundle.Key.Curve)
		if entry.KeyInfo != nil {
			entry.KeyInfo.Exportable = bundle.Attributes.Exportable
		}
		if len(bundle.Key.Ops) > 0 {
			entry.Attributes["key_ops"] = lower(bundle.Key.Ops)
		}
	case record.ClassCertificate:
		var bundle certificateBundle
		if err := s.getItem(host, c, name, &bundle); err != nil {
			return err
		}
		return describeCertificate(bundle, entry)
	case record.ClassSecret:
	}
	return nil
}

func (s *scan) getItem(host string, c collection, name string, out any) error {
	target := "https://" + host + "/" + c.object + "/" + url.PathEscape(name) +
		"?api-version=" + vaultAPIVersion
	_, err := s.client.Get(s.Ctx, target, out)
	return err
}

// keyInfo turns Key Vault's key type, such as RSA-HSM, into Ilune's terms. It
// returns nil for a type it does not know.
func keyInfo(keyType, modulus, curve string) *record.EntryKey {
	family, hsm := strings.CutSuffix(keyType, "-HSM")
	info := &record.EntryKey{HardwareBacked: &hsm}
	switch family {
	case "RSA":
		info.Algorithm = record.KeyRSA
		info.Size = modulusBits(modulus)
	case "EC":
		info.Algorithm, info.Curve = record.KeyEC, curve
	case "oct":
		info.Algorithm = record.KeySymmetric
	default:
		return nil
	}
	return info
}

// modulusBits returns the size of an RSA key, or 0 if the modulus cannot be
// read.
func modulusBits(modulus string) int {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(modulus, "="))
	if err != nil {
		return 0
	}
	return new(big.Int).SetBytes(raw).BitLen()
}

// describeCertificate fills in a certificate entry. The policy says whether the
// key is in hardware or exportable, and whether Key Vault can and will renew
// it. The key's algorithm, size and curve come only from the certificate,
// because the policy describes the next renewal.
func describeCertificate(bundle certificateBundle, entry *record.SecretEntry) error {
	certificate := &record.EntryCertificate{}
	entry.Certificate = certificate
	var flags keyFlags
	if policy := bundle.Policy; policy != nil {
		hsm := strings.HasSuffix(policy.KeyProperties.Type, "-HSM")
		flags = keyFlags{hardwareBacked: &hsm, exportable: policy.KeyProperties.Exportable}
		renews := false
		for _, action := range policy.LifetimeActions {
			renews = renews || strings.EqualFold(action.Action.Type, "AutoRenew")
		}
		certificate.AutoRenew = &renews
		if issuer := policy.Issuer.Name; issuer != "" {
			renewable := !strings.EqualFold(issuer, unknownIssuer)
			certificate.Renewable = &renewable
		}
	}
	if bundle.CER == "" {
		return nil
	}
	der, err := base64.StdEncoding.DecodeString(bundle.CER)
	if err != nil {
		return fmt.Errorf("%w %s: %w", errBadCertificate, entry.DisplayName, err)
	}
	parsed, err := parseCertificate(der)
	if err != nil {
		return fmt.Errorf("%w %s: %w", errBadCertificate, entry.DisplayName, err)
	}
	certificate.Subject, certificate.Issuer = parsed.subject, parsed.issuer
	certificate.SignatureAlgorithm = parsed.signatureAlgorithm
	certificate.AltNames = parsed.altNames
	entry.KeyInfo = certificateKey(parsed.publicKey, flags)
	return nil
}

type keyFlags struct {
	hardwareBacked, exportable *bool
}

func altNames(certificate *x509.Certificate) []string {
	names := append([]string{}, certificate.DNSNames...)
	names = append(names, certificate.EmailAddresses...)
	for _, ip := range certificate.IPAddresses {
		names = append(names, ip.String())
	}
	for _, uri := range certificate.URIs {
		names = append(names, uri.String())
	}
	if len(names) == 0 {
		return nil
	}
	return names
}

// certificateKey describes the certificate's key. It returns nil for a type
// that Ilune does not describe, such as Ed25519.
func certificateKey(publicKey any, flags keyFlags) *record.EntryKey {
	info := &record.EntryKey{HardwareBacked: flags.hardwareBacked, Exportable: flags.exportable}
	switch key := publicKey.(type) {
	case *rsa.PublicKey:
		info.Algorithm, info.Size = record.KeyRSA, key.N.BitLen()
	case *ecdsa.PublicKey:
		info.Algorithm, info.Curve = record.KeyEC, key.Curve.Params().Name
	default:
		return nil
	}
	return info
}

// accessScopes returns the scopes where a grant gives access to an entry. In a
// vault with access policies, that is only the vault. With Azure RBAC it is the
// entry, the vault and every level above it.
//
// A certificate is also reached through the secret with the same name, which
// holds the certificate and, if exportable, its private key. The key with the
// same name does not count, because a role on it cannot read the secret. So
// roles that use the key are missed, as the docs say.
func accessScopes(v vault, c collection, name string) []string {
	store := v.store().Key
	if !v.Properties.RBAC {
		return []string{store}
	}
	name = strings.ToLower(name)
	scopes := []string{store + "/" + c.object + "/" + name}
	if c.class == record.ClassCertificate {
		scopes = append(scopes, store+"/"+secretCollection.object+"/"+name)
	}
	scopes = append(scopes, store)
	// /subscriptions/<id>/resourcegroups/<name>/providers/...
	segments := strings.Split(strings.Trim(strings.ToLower(v.ID), "/"), "/")
	if len(segments) >= 4 && segments[0] == "subscriptions" && segments[2] == "resourcegroups" {
		scopes = append(scopes,
			resourceKey("/"+strings.Join(segments[:4], "/")),
			resourceKey("/"+strings.Join(segments[:2], "/")))
	}
	return append(scopes, v.inheritedScopes...)
}
