package scanconfig

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"go.yaml.in/yaml/v3"

	"github.com/ilunesec/ilune/sdk/fetch"
)

type countingCredential struct {
	calls   int
	expires time.Time
	err     error
}

func (c *countingCredential) GetToken(
	context.Context, policy.TokenRequestOptions,
) (azcore.AccessToken, error) {
	c.calls++
	return azcore.AccessToken{Token: "token", ExpiresOn: c.expires}, c.err
}

func TestCachedTokens(t *testing.T) {
	now := time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)
	credential := &countingCredential{expires: now.Add(time.Hour)}
	tokens := newCachedTokens(credential, func() time.Time { return now })
	ctx := context.Background()

	for range 3 {
		if _, err := tokens.Token(ctx, "scope-a"); err != nil {
			t.Fatalf("Token: %v", err)
		}
	}
	if credential.calls != 1 {
		t.Errorf("credential was asked %d times for one scope, want 1", credential.calls)
	}

	if _, err := tokens.Token(ctx, "scope-b"); err != nil {
		t.Fatalf("Token: %v", err)
	}
	if credential.calls != 2 {
		t.Errorf("a second scope reused the first scope's token")
	}

	now = now.Add(time.Hour - time.Minute)
	if _, err := tokens.Token(ctx, "scope-a"); err != nil {
		t.Fatalf("Token: %v", err)
	}
	if credential.calls != 3 {
		t.Errorf("a token within the refresh margin of expiry was reused")
	}

	credential.err = errors.New("sign-in required")
	now = now.Add(2 * time.Hour)
	if _, err := tokens.Token(ctx, "scope-a"); err == nil {
		t.Error("Token hid the credential's error")
	}
}

type recordingTokens struct {
	scopes []string
}

func (r *recordingTokens) Token(_ context.Context, scope string) (string, error) {
	r.scopes = append(r.scopes, scope)
	return "token", nil
}

// For some hosts, such as Azure Key Vaults, the token's audience is not the
// host itself.
func TestBearerSignerUsesDeclaredAudiences(t *testing.T) {
	tokens := &recordingTokens{}
	signer := &bearerSigner{tokens: tokens, audiences: map[string]string{
		"*.vault.azure.net":        "https://vault.azure.net",
		"*.managedhsm.azure.net":   "https://managedhsm.azure.net",
		"*.eu.vault.azure.net":     "https://eu.example",
		"special.graph.example":    "https://special.example",
		"*.graph.microsoft.com.cn": "https://cn.example",
	}}
	for host, want := range map[string]string{
		"graph.microsoft.com":       "https://graph.microsoft.com/.default",
		"contoso.vault.azure.net":   "https://vault.azure.net/.default",
		"a.eu.vault.azure.net":      "https://eu.example/.default",
		"special.graph.example":     "https://special.example/.default",
		"vault.azure.net":           "https://vault.azure.net/.default",
		"evilvault.azure.net":       "https://evilvault.azure.net/.default",
		"contoso.vault.azure.net.x": "https://contoso.vault.azure.net.x/.default",
	} {
		tokens.scopes = nil
		request, err := http.NewRequestWithContext(context.Background(), http.MethodGet,
			"https://"+host+"/x", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := signer.Sign(request); err != nil {
			t.Fatalf("Sign: %v", err)
		}
		if len(tokens.scopes) != 1 || tokens.scopes[0] != want {
			t.Errorf("%s: scopes %v, want %s", host, tokens.scopes, want)
		}
	}
}

// A token without a lease is never refreshed.
func TestVaultSignerRefreshesBeforeExpiry(t *testing.T) {
	now := time.Date(2026, 10, 20, 9, 0, 0, 0, time.UTC)
	logins := 0
	ttl := time.Hour
	signer := newVaultSigner(func(context.Context, string) (string, time.Duration, error) {
		logins++
		return "token", ttl, nil
	}, func() time.Time { return now })
	ctx := context.Background()
	use := func() {
		t.Helper()
		if _, err := signer.token(ctx, "https://vault.example"); err != nil {
			t.Fatalf("token: %v", err)
		}
	}

	use()
	now = now.Add(ttl - tokenRefreshMargin - time.Second)
	use()
	if logins != 1 {
		t.Fatalf("logins = %d before the refresh margin, want 1", logins)
	}
	now = now.Add(2 * time.Second)
	use()
	if logins != 2 {
		t.Fatalf("logins = %d inside the refresh margin, want 2", logins)
	}

	// A lease shorter than twice the margin is refreshed halfway through.
	ttl = time.Minute
	now = now.Add(2 * time.Hour)
	use()
	now = now.Add(31 * time.Second)
	use()
	if logins != 4 {
		t.Fatalf("logins = %d after half a short lease, want 4", logins)
	}

	ttl = 0
	now = now.Add(time.Hour)
	use()
	now = now.Add(1000 * time.Hour)
	use()
	if logins != 5 {
		t.Errorf("logins = %d for a token without a lease, want 5", logins)
	}
}

type fixedCredential struct {
	issued string
	err    error
}

func (f fixedCredential) GetToken(
	context.Context, policy.TokenRequestOptions,
) (azcore.AccessToken, error) {
	return azcore.AccessToken{Token: f.issued}, f.err
}

// jwt makes an unsigned token, because Ilune reads only its claims.
func jwt(t *testing.T, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return "eyJhbGciOiJub25lIn0." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"
}

func TestTenantBoundRefusesAnotherTenant(t *testing.T) {
	const tenant = "aaaaaaaa-1111-4bcd-8ef0-111111111111"
	failed := errors.New("no identity on this host")
	tests := map[string]struct {
		credential fixedCredential
		want       string
	}{
		"same tenant, other case": {fixedCredential{issued: jwt(t, map[string]any{
			"tid": strings.ToUpper(tenant),
		})}, ""},
		"another tenant": {
			fixedCredential{issued: jwt(t, map[string]any{
				"tid": "22222222-2222-2222-2222-222222222222",
			})},
			"signs in to tenant 22222222-2222-2222-2222-222222222222, but the source's " +
				"tenant_id is \"" + tenant + "\"",
		},
		"no tenant claim": {
			fixedCredential{issued: jwt(t, map[string]any{"oid": "x"})}, "no tid claim",
		},
		"empty tenant claim": {
			fixedCredential{issued: jwt(t, map[string]any{"tid": ""})}, "no tid claim",
		},
		"not a JWT":          {fixedCredential{issued: "opaque-token-value"}, "not a signed JWT"},
		"payload not base64": {fixedCredential{issued: "a.!.c"}, "decode its payload"},
		"claims not JSON":    {fixedCredential{issued: "a.bm90IGpzb24.c"}, "read its claims"},
		"credential failed":  {fixedCredential{err: failed}, failed.Error()},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			bound := tenantBound{credential: tt.credential, tenant: tenant}
			token, err := bound.GetToken(context.Background(), policy.TokenRequestOptions{})
			if tt.want == "" {
				if err != nil || token.Token != tt.credential.issued {
					t.Errorf("GetToken = %q, %v; want the token", token.Token, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) || token.Token != "" {
				t.Fatalf("GetToken = %q, %v; want no token and %q", token.Token, err, tt.want)
			}
			if tt.credential.issued != "" && strings.Contains(err.Error(), tt.credential.issued) {
				t.Error("the error quotes the token")
			}
		})
	}
}

func TestManagedIdentityIsBoundToTheSourcesTenant(t *testing.T) {
	var credential Credential
	if err := yaml.Unmarshal([]byte("type: managed_identity"), &credential); err != nil {
		t.Fatal(err)
	}
	build, err := azureTypes[TypeManagedIdentity].parse(credential)
	if err != nil {
		t.Fatal(err)
	}
	const tenant = "11111111-1111-1111-1111-111111111111"
	signer, err := build(Source{Settings: map[string]string{settingTenantID: tenant}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	bearer, ok := signer.(*bearerSigner)
	if !ok {
		t.Fatalf("signer is a %T, want *bearerSigner", signer)
	}
	cached, ok := bearer.tokens.(*cachedTokens)
	if !ok {
		t.Fatalf("tokens are a %T, want *cachedTokens", bearer.tokens)
	}
	if bound, ok := cached.credential.(tenantBound); !ok || bound.tenant != tenant {
		t.Errorf("the managed identity's credential %T is not bound to tenant %s",
			cached.credential, tenant)
	}
}

// A managed identity cannot move to another tenant, so its sign-in is not tried
// again. A failure of the identity endpoint can pass.
func TestOnlyAnotherTenantsIdentityIsRefused(t *testing.T) {
	const tenant = "11111111-1111-1111-1111-111111111111"
	other := jwt(t, map[string]any{"tid": "22222222-2222-2222-2222-222222222222"})
	for name, tt := range map[string]struct {
		credential fixedCredential
		refused    bool
	}{
		"another tenant":  {fixedCredential{issued: other}, true},
		"endpoint failed": {fixedCredential{err: context.DeadlineExceeded}, false},
	} {
		signer := &bearerSigner{tokens: newCachedTokens(
			tenantBound{credential: tt.credential, tenant: tenant}, time.Now)}
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
			"https://graph.microsoft.com/v1.0/applications", nil)
		if err != nil {
			t.Fatal(err)
		}
		err = signer.Sign(request)
		refused := errors.As(err, new(*fetch.RefusedSignInError))
		if !errors.As(err, new(*fetch.SignInError)) || refused != tt.refused {
			t.Errorf("%s: Sign error = %v, want a SignInError, refused %v", name, err, tt.refused)
		}
	}
}
