package scanconfig_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"

	"github.com/ilunesec/ilune/internal/scanconfig"
	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/fetch"
)

// signInCase is a credential type that signs in through the transport Ilune
// gives it.
type signInCase struct {
	name, host string
	// refusal is the answer the provider gives for a wrong or revoked secret.
	refusal int
	body    string
	// again is a 400 answer that asks for another try. It is empty for Google,
	// whose library reads no error code from a service account sign-in.
	again  string
	signer func(t *testing.T, base http.RoundTripper) (scanconfig.Signer, error)
}

func signInCases() []signInCase {
	azure := func(credential string) func(*testing.T, http.RoundTripper) (scanconfig.Signer, error) {
		return func(t *testing.T, base http.RoundTripper) (scanconfig.Signer, error) {
			t.Helper()
			t.Setenv("ILUNE_TEST_SECRET", "not-a-real-secret")
			return loadSource(t, "entra", credential).Signer(azureSignIn, base)
		}
	}
	oauth2Case := func(grant, identity string) func(*testing.T, http.RoundTripper) (
		scanconfig.Signer, error,
	) {
		return func(t *testing.T, base http.RoundTripper) (scanconfig.Signer, error) {
			t.Helper()
			t.Setenv("ILUNE_TEST_SECRET", "not-a-real-secret")
			credential := "{type: " + grant + ", token_url: 'https://ss.example/token', " +
				identity + ": ilune, secret_env: ILUNE_TEST_SECRET}"
			return load(t, oauth2Source(credential)).Sources["o"].Signer(oauth2SignIn, base)
		}
	}
	const again = `{"error":"temporarily_unavailable"}`
	const awsHost = "https://secretsmanager.eu-west-1.amazonaws.com/"
	return []signInCase{
		{
			"azure client secret", "https://127.0.0.1/", http.StatusUnauthorized,
			`{"error":"invalid_client"}`, again,
			azure("{type: client_secret, client_id: c, secret_env: ILUNE_TEST_SECRET}"),
		},
		{
			"azure workload identity", "https://127.0.0.1/", http.StatusBadRequest,
			`{"error":"invalid_request"}`, again,
			azure("{type: workload_identity, client_id: c, token_env: ILUNE_TEST_SECRET}"),
		},
		{
			"oauth2 client credentials", "https://127.0.0.1/", http.StatusUnauthorized,
			`{"error":"invalid_client"}`, again,
			oauth2Case("oauth2_client_credentials", "client_id"),
		},
		{
			"oauth2 password", "https://127.0.0.1/",
			http.StatusBadRequest, `{"error":"invalid_grant"}`, again,
			oauth2Case("oauth2_password", "username"),
		},
		{
			"google service account", "https://secretmanager.googleapis.com/",
			http.StatusBadRequest, `{"error":"invalid_grant"}`, "", googleSignerFor,
		},
		{
			"aws web identity", awsHost, http.StatusForbidden,
			`<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>`,
			"<ErrorResponse><Error><Code>IDPCommunicationError</Code></Error></ErrorResponse>",
			awsSignerFor,
		},
	}
}

func googleSignerFor(t *testing.T, base http.RoundTripper) (scanconfig.Signer, error) {
	t.Helper()
	file := serviceAccountFile(t, "https://oauth2.example/token")
	return load(t, googleSourceFor(t, file)).Sources["g"].Signer(googleSignIn, base)
}

func awsSignerFor(t *testing.T, base http.RoundTripper) (scanconfig.Signer, error) {
	t.Helper()
	isolateAWSChain(t)
	t.Setenv("AWS_REGION", "eu-west-1")
	t.Setenv("AWS_MAX_ATTEMPTS", "1")
	t.Setenv("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/ilune")
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", writeFile(t, "file.web.token"))
	source := load(t, "sources:\n  a:\n    integration: aws\n"+
		"    hosts: [secretsmanager.eu-west-1.amazonaws.com]\n"+
		"    credential: {type: aws_default}\n").Sources["a"]
	return source.Signer(sdk.SignIn{AuthMethods: []string{scanconfig.AuthMethodAWS}}, base)
}

// provider answers every request with status and body. It answers the Entra
// discovery requests, which come before the sign-in itself.
func provider(t *testing.T, status int, body string) http.RoundTripper {
	t.Helper()
	var discovery []string
	entra := fakeEntra(t, &discovery)
	return roundTripFunc(func(request *http.Request) (*http.Response, error) {
		path := request.URL.Path
		if strings.HasSuffix(path, "/discovery/instance") ||
			strings.HasSuffix(path, "/openid-configuration") {
			return entra.RoundTrip(request)
		}
		return &http.Response{
			StatusCode: status, Request: request, Body: io.NopCloser(strings.NewReader(body)),
			Header: http.Header{"Content-Type": {"application/json"}},
		}, nil
	})
}

// signInAnswer is what a sign-in gets back.
type signInAnswer struct {
	name    string
	base    http.RoundTripper
	refused bool
}

// Only a refusal is marked. A provider that is busy, down or out of reach can
// answer on the next attempt, so those failures keep their retries.
func TestOnlyARefusedCredentialIsMarkedRefused(t *testing.T) {
	failing := func(err error) http.RoundTripper {
		return roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, err })
	}
	for _, c := range signInCases() {
		transports := []signInAnswer{
			{"refused", provider(t, c.refusal, c.body), true},
			{"busy", provider(t, http.StatusTooManyRequests, `{}`), false},
			{"down", provider(t, http.StatusServiceUnavailable, `{}`), false},
			{"not found", failing(&net.DNSError{Err: "no such host", IsNotFound: true}), false},
			{"timed out", failing(os.ErrDeadlineExceeded), false},
		}
		if c.again != "" {
			transports = append(transports, signInAnswer{
				"asked to try again", provider(t, http.StatusBadRequest, c.again), false,
			})
		}
		for _, transport := range transports {
			t.Run(c.name+" "+transport.name, func(t *testing.T) {
				signer, err := c.signer(t, transport.base)
				if err != nil {
					t.Fatalf("Signer: %v", err)
				}
				// The Azure library's own retries would make the test sleep.
				ctx := policy.WithRetryOptions(t.Context(), policy.RetryOptions{MaxRetries: -1})
				err = signer.Sign(httptestRequestContext(t, ctx, c.host))
				if err == nil {
					t.Fatal("Sign succeeded")
				}
				if !errors.As(err, new(*fetch.SignInError)) {
					t.Errorf("Sign error = %v, want a SignInError", err)
				}
				if got := errors.As(err, new(*fetch.RefusedSignInError)); got != transport.refused {
					t.Errorf("refused = %v, want %v: %v", got, transport.refused, err)
				}
			})
		}
	}
}

// The token endpoint is on the source's own host, as Secret Server's is. A
// wrong password must be sent once, and the source is still what failed.
func TestARefusedPasswordOnTheSourcesHostIsSentOnce(t *testing.T) {
	t.Setenv("ILUNE_TEST_SECRET", "not-a-real-secret")
	sent := 0
	refusing := provider(t, http.StatusBadRequest, `{"error":"invalid_grant"}`)
	base := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		sent++
		return refusing.RoundTrip(request)
	})
	source := load(t, oauth2Source("{type: oauth2_password, "+
		"token_url: 'https://ss.example/oauth2/token', username: ilune, "+
		"secret_env: ILUNE_TEST_SECRET}")).Sources["o"]
	signer, err := source.Signer(oauth2SignIn, base)
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	client := &fetch.Client{
		HTTP:  source.Client(signer, base),
		Sleep: func(context.Context, time.Duration) error { return nil },
	}
	_, err = client.Get(t.Context(), "https://ss.example/SecretServer/api/v1/secrets", nil)
	if sent != 1 {
		t.Errorf("the password was sent %d times, want once", sent)
	}
	if got := fetch.Reason(err); got != fetch.ReasonProviderError {
		t.Errorf("Reason = %s, want %s: %v", got, fetch.ReasonProviderError, err)
	}
}

func httptestRequestContext(t *testing.T, ctx context.Context, url string) *http.Request {
	t.Helper()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	return request
}
