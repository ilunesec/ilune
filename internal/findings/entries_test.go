package findings_test

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ilunesec/ilune/internal/store/db"
	"github.com/ilunesec/ilune/record"
)

// This entry expires long after the scan, so only the key and certificate
// checks can match it.
func entry(key string, class record.EntryClass) record.SecretEntry {
	return record.SecretEntry{
		Type: record.TypeSecretEntry, Key: key, Unit: unitApps, Kind: "fake.entry",
		Class: class, Store: record.Ref{Key: "fake:store", RefKind: record.RefResource},
		DisplayName: key, Expiry: "2028-01-01T00:00:00Z", State: record.CredentialActive,
	}
}

func key(name string, info record.EntryKey) record.Line {
	e := entry(name, record.ClassKey)
	e.KeyInfo = &info
	return e
}

func certificate(name string, details record.EntryCertificate) record.Line {
	e := entry(name, record.ClassCertificate)
	e.Certificate = &details
	return e
}

// A value that was not reported must not match.
func TestKeyAndCertificateChecks(t *testing.T) {
	yes, no := true, false
	exportableCert := entry("fake:cert-exportable", record.ClassCertificate)
	exportableCert.KeyInfo = &record.EntryKey{Algorithm: record.KeyRSA, Size: 2048, Exportable: &yes}
	keptCert := entry("fake:cert-kept", record.ClassCertificate)
	keptCert.KeyInfo = &record.EntryKey{Algorithm: record.KeyRSA, Size: 2048, Exportable: &no}
	smallCert := entry("fake:cert-rsa-1024", record.ClassCertificate)
	smallCert.KeyInfo = &record.EntryKey{Algorithm: record.KeyRSA, Size: 1024}
	h := newHarness(t)
	h.scan([]record.Line{
		key("fake:rsa-1024", record.EntryKey{Algorithm: record.KeyRSA, Size: 1024}),
		key("fake:rsa-2048", record.EntryKey{Algorithm: record.KeyRSA, Size: 2048}),
		key("fake:rsa-unknown", record.EntryKey{Algorithm: record.KeyRSA}),
		key("fake:ec-p224", record.EntryKey{Algorithm: record.KeyEC, Curve: "P-224"}),
		key("fake:ec-p256k", record.EntryKey{Algorithm: record.KeyEC, Curve: "P-256K"}),
		key("fake:ec-unknown", record.EntryKey{Algorithm: record.KeyEC, Curve: "brainpoolP160r1"}),
		key("fake:aes", record.EntryKey{Algorithm: record.KeySymmetric}),
		key("fake:exportable", record.EntryKey{Algorithm: record.KeyRSA, Size: 3072, Exportable: &yes}),
		key("fake:kept", record.EntryKey{Algorithm: record.KeyRSA, Size: 3072, Exportable: &no}),
		exportableCert, keptCert, smallCert,
		certificate("fake:sha1", record.EntryCertificate{SignatureAlgorithm: "SHA1-RSA"}),
		certificate("fake:ecdsa-sha1", record.EntryCertificate{SignatureAlgorithm: "ECDSA-SHA1"}),
		certificate("fake:md5", record.EntryCertificate{SignatureAlgorithm: "MD5-RSA"}),
		certificate("fake:md2", record.EntryCertificate{SignatureAlgorithm: "MD2-RSA"}),
		certificate("fake:sha256", record.EntryCertificate{SignatureAlgorithm: "SHA256-RSA"}),
		certificate("fake:oid", record.EntryCertificate{SignatureAlgorithm: "1.2.3.4"}),
		certificate("fake:manual", record.EntryCertificate{Renewable: &yes, AutoRenew: &no}),
		certificate("fake:renews", record.EntryCertificate{Renewable: &yes, AutoRenew: &yes}),
		certificate("fake:other-ca", record.EntryCertificate{Renewable: &no, AutoRenew: &no}),
		certificate("fake:renewable-unknown", record.EntryCertificate{AutoRenew: &no}),
	}, nil)
	want := []string{
		"certificate_not_auto_renewed fake:manual",
		"key_exportable fake:cert-exportable",
		"key_exportable fake:exportable",
		"key_too_small fake:cert-rsa-1024",
		"key_too_small fake:ec-p224",
		"key_too_small fake:rsa-1024",
		"weak_signature_algorithm fake:ecdsa-sha1",
		"weak_signature_algorithm fake:md2",
		"weak_signature_algorithm fake:md5",
		"weak_signature_algorithm fake:sha1",
	}
	if got := h.open(); !slices.Equal(got, want) {
		t.Errorf("open findings:\n%v\nwant\n%v", got, want)
	}
}

func never(key string, class record.EntryClass) record.SecretEntry {
	e := entry(key, class)
	e.Expiry = record.ExpiryNone
	return e
}

// A key or certificate without an end date is not a finding.
func TestOnlySecretsThatNeverExpireAreLongLived(t *testing.T) {
	h := newHarness(t)
	h.scan([]record.Line{
		never("fake:secret", record.ClassSecret),
		never("fake:key", record.ClassKey),
		never("fake:cert", record.ClassCertificate),
		credential("fake:client-secret", record.CredentialSecret, record.ExpiryNone),
	}, nil)
	want := []string{"secret_no_expiry fake:client-secret", "secret_no_expiry fake:secret"}
	if got := h.open(); !slices.Equal(got, want) {
		t.Errorf("open findings:\n%v\nwant\n%v", got, want)
	}
}

// Keys used to count as long-lived secrets. Findings from then must not stay
// open.
func TestAKeysSecretNoExpiryFindingResolves(t *testing.T) {
	h := newHarness(t)
	h.scan([]record.Line{never("fake:key", record.ClassKey)}, nil)
	h.openEarlierFinding("secret_no_expiry", "fake:key")
	if got := h.open(); !slices.Equal(got, []string{"secret_no_expiry fake:key"}) {
		t.Fatalf("before the scan: %v, want the earlier finding open", got)
	}
	h.scan([]record.Line{never("fake:key", record.ClassKey)}, nil)
	rows := h.findings(pgtype.Bool{})
	if len(rows) != 1 || rows[0].ResolvedReason.String != "no_longer_matches" {
		t.Errorf("after the scan: %+v, want the finding resolved as no longer matching", rows)
	}
}

// openEarlierFinding stores a finding as if an earlier evaluation had made it.
func (h *harness) openEarlierFinding(check, key string) {
	h.t.Helper()
	var object uuid.UUID
	h.sql(func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id FROM objects WHERE key = $1`, key).Scan(&object)
	})
	data, err := json.Marshal([]map[string]any{{
		"check_id": check, "severity": "medium", "object_id": object,
		"unit": string(unitApps), "records": []any{}, "detail": map[string]any{},
	}})
	if err != nil {
		h.t.Fatal(err)
	}
	source := h.sourceID("tenant")
	h.inWorkspace(func(ctx context.Context, q *db.Queries) error {
		return q.UpsertFindings(ctx, db.UpsertFindingsParams{
			WorkspaceID: h.workspace, SourceID: source, RunID: uuid.New(),
			Evaluation: uuid.New(), Findings: data,
		})
	})
}
