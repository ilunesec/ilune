package scanconfig_test

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ilunesec/ilune/internal/scanconfig"
	"github.com/ilunesec/ilune/sdk"
	"github.com/ilunesec/ilune/sdk/fetch"
)

var awsSignIn = sdk.SignIn{AuthMethods: []string{"aws"}}

// isolateAWS gives AWS test credentials, and hides any real ones on the
// machine.
func isolateAWS(t *testing.T) {
	t.Helper()
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_CONFIG_FILE", "/dev/null")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
}

func TestAWSSignsForTheHostsServiceAndRegion(t *testing.T) {
	isolateAWS(t)
	p := load(t, "sources:\n  a:\n    integration: aws\n"+
		"    hosts: [secretsmanager.eu-west-1.amazonaws.com]\n"+
		"    credential: {type: aws_default}\n").Sources["a"]
	signer, err := p.Signer(awsSignIn, nil)
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	request, err := http.NewRequest(http.MethodPost, //nolint:noctx // A test request.
		"https://secretsmanager.eu-west-1.amazonaws.com/", strings.NewReader(`{"MaxResults":100}`))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-Amz-Target", "secretsmanager.ListSecrets")
	if err := signer.Sign(request); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	auth := request.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/") ||
		!strings.Contains(auth, "/eu-west-1/secretsmanager/aws4_request") ||
		!strings.Contains(auth, "x-amz-target") {
		t.Errorf("Authorization = %q", auth)
	}
	body, _ := io.ReadAll(request.Body)
	if string(body) != `{"MaxResults":100}` {
		t.Errorf("body after signing = %q, want it intact", body)
	}
}

func TestAWSRefusesHostsThatAreNotRegionalEndpoints(t *testing.T) {
	isolateAWS(t)
	p := load(t, "sources:\n  a:\n    integration: aws\n    hosts: [a.example]\n"+
		"    credential: {type: aws_default}\n").Sources["a"]
	signer, err := p.Signer(awsSignIn, nil)
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	for _, url := range []string{
		"https://attacker.example/", "https://amazonaws.com.attacker.example/",
	} {
		request, _ := http.NewRequest(http.MethodGet, url, nil) //nolint:noctx // A test request.
		if err := signer.Sign(request); err == nil || !strings.Contains(err.Error(), "refused") {
			t.Errorf("%s: error = %v, want a refusal", url, err)
		}
	}
}

func TestAWSRejectsUnknownSettings(t *testing.T) {
	path := writeFile(t, "sources:\n  a:\n    integration: aws\n"+
		"    hosts: [a.example]\n    credential: {type: aws_default, access_key: x}\n")
	_, _, err := scanconfig.Load(path, options())
	if err == nil || !strings.Contains(err.Error(), "access_key") {
		t.Errorf("error = %v, want the unknown setting named", err)
	}
}

// awsChainSetup makes AWS get its credentials from endpoint.
type awsChainSetup struct {
	name     string
	setup    func(t *testing.T, endpoint string)
	response string
}

var awsChainSetups = []awsChainSetup{
	{
		name: "web identity",
		setup: func(t *testing.T, endpoint string) {
			t.Helper()
			token := filepath.Join(t.TempDir(), "token")
			if err := os.WriteFile(token, []byte("web-identity-token"), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", token)
			t.Setenv("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/ilune-test")
			t.Setenv("AWS_ENDPOINT_URL_STS", endpoint)
		},
		response: `<AssumeRoleWithWebIdentityResponse ` +
			`xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleWithWebIdentityResult>` +
			`<Credentials><AccessKeyId>ASIAISSUEDEXAMPLE</AccessKeyId>` +
			`<SecretAccessKey>issued-secret</SecretAccessKey><SessionToken>issued-token` +
			`</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials>` +
			`</AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`,
	},
	{
		// These endpoints use plain http on ECS and EKS.
		name: "container credentials",
		setup: func(t *testing.T, endpoint string) {
			t.Helper()
			t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", endpoint+"/credentials")
		},
		response: `{"AccessKeyId":"ASIAISSUEDEXAMPLE","SecretAccessKey":"issued-secret",` +
			`"Token":"issued-token","Expiration":"2099-01-01T00:00:00Z"}`,
	},
}

// isolateAWSChain hides every source of AWS credentials, so that a test can add
// just one.
func isolateAWSChain(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE",
		"AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN", "AWS_ROLE_SESSION_NAME",
		"AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_STS", "AWS_CONTAINER_CREDENTIALS_FULL_URI",
		"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", "AWS_DEFAULT_PROFILE",
		"AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "AWS_CA_BUNDLE",
	} {
		t.Setenv(name, "")
	}
	t.Setenv("AWS_CONFIG_FILE", "/dev/null")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_REGION", "eu-west-1")
}

func signWithAWSChain(t *testing.T) (*http.Request, error) {
	t.Helper()
	p := load(t, "sources:\n  a:\n    integration: aws\n"+
		"    hosts: [secretsmanager.eu-west-1.amazonaws.com]\n"+
		"    credential: {type: aws_default}\n").Sources["a"]
	signer, err := p.Signer(awsSignIn, nil)
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
		"https://secretsmanager.eu-west-1.amazonaws.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	return request, signer.Sign(request)
}

func TestAWSSignInGetsCredentialsFromTheChain(t *testing.T) {
	for _, chain := range awsChainSetups {
		t.Run(chain.name, func(t *testing.T) {
			isolateAWSChain(t)
			endpoint := httptest.NewServer(http.HandlerFunc(
				func(w http.ResponseWriter, _ *http.Request) {
					_, _ = io.WriteString(w, chain.response)
				}))
			t.Cleanup(endpoint.Close)
			chain.setup(t, endpoint.URL)
			request, err := signWithAWSChain(t)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			auth := request.Header.Get("Authorization")
			if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=ASIAISSUEDEXAMPLE/") {
				t.Errorf("Authorization = %q, want the issued key", auth)
			}
		})
	}
}

// A redirect would send secrets such as X-Amz-Security-Token to another host.
// The AWS SDK's own client follows 307 and 308 redirects, so Ilune has to
// replace it.
func TestAWSSignInNeverFollowsARedirect(t *testing.T) {
	for _, chain := range awsChainSetups {
		for _, status := range []int{
			http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect,
		} {
			t.Run(fmt.Sprintf("%s %d", chain.name, status), func(t *testing.T) {
				signInThroughRedirect(t, chain, status)
			})
		}
	}
}

// signInThroughRedirect signs in at a server that redirects to a second one.
// The second server must get no request.
func signInThroughRedirect(t *testing.T, chain awsChainSetup, status int) {
	t.Helper()
	isolateAWSChain(t)
	var reached, redirected atomic.Int32
	elsewhere := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) {
			reached.Add(1)
			_, _ = io.WriteString(w, chain.response)
		}))
	t.Cleanup(elsewhere.Close)
	redirecting := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			redirected.Add(1)
			http.Redirect(w, r, elsewhere.URL+"/credentials", status)
		}))
	t.Cleanup(redirecting.Close)
	chain.setup(t, redirecting.URL)
	_, err := signWithAWSChain(t)
	var signIn *fetch.SignInError
	if !errors.As(err, &signIn) {
		t.Errorf("error = %v, want a sign-in error", err)
	}
	if redirected.Load() == 0 {
		t.Error("the sign-in endpoint got no request, so the redirect went untested")
	}
	if n := reached.Load(); n != 0 {
		t.Errorf("the redirect target got %d requests, want 0", n)
	}
}
