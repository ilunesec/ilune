package access_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ilunesec/ilune/internal/access"
)

func encoded(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

// The time a token was issued decides whether a password change refuses it, so
// the verifier must pass it on.
func TestTheVerifierReadsWhenATokenWasIssued(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	published, err := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "alg": "RS256",
		"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	keys := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(published)
	}))
	t.Cleanup(keys.Close)
	verifier, err := access.NewOIDCVerifier(context.Background(), access.OIDCConfig{
		Issuer: dexIssuer, Audience: "ilune-web", KeysURL: keys.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	issued := time.Now().Add(-time.Minute).Truncate(time.Second)
	payload := encoded(t, map[string]string{"alg": "RS256"}) + "." + encoded(t, map[string]any{
		"iss": dexIssuer, "aud": "ilune-web", "sub": "carol",
		"iat": issued.Unix(), "exp": issued.Add(time.Hour).Unix(),
	})
	sum := sha256.Sum256([]byte(payload))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	identity, err := verifier.Verify(context.Background(),
		payload+"."+base64.RawURLEncoding.EncodeToString(signature))
	if err != nil || !identity.IssuedAt.Equal(issued) {
		t.Errorf("identity = %+v, %v; want it issued at %v", identity, err, issued)
	}
}
