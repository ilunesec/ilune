package scanconfig

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"

	"github.com/ilunesec/ilune/sdk/fetch"
)

// AuthMethodGoogle sends a Google Cloud access token.
const AuthMethodGoogle = "google"

// TypeGoogleDefault uses Google's Application Default Credentials. They come
// from the file named in GOOGLE_APPLICATION_CREDENTIALS, from gcloud's
// application default login, or from the metadata server where Ilune runs. If
// credentials_file is set, Ilune uses that file instead. It can hold a service
// account key, or a configuration for workload identity federation or
// impersonation.
const TypeGoogleDefault = "google_default"

// googleScope is the scope that Google Cloud's read APIs accept. The identity's
// IAM roles, not the scope, limit what the token can do.
const googleScope = "https://www.googleapis.com/auth/cloud-platform"

// googleFileTypes are the kinds of credential file that Ilune accepts. It
// refuses any other kind.
var googleFileTypes = []google.CredentialsType{
	google.ServiceAccount, google.ExternalAccount, google.ImpersonatedServiceAccount,
}

type googleSettings struct {
	CredentialsFile string `yaml:"credentials_file"`
}

var googleTypes = map[string]credentialType{
	TypeGoogleDefault: {
		authMethod: AuthMethodGoogle, parse: parseGoogleDefault,
		settings: []field{{name: "credentials_file"}},
	},
}

func parseGoogleDefault(c Credential) (buildSigner, error) {
	settings, err := decodeSettings[googleSettings](c)
	if err != nil {
		return nil, err
	}
	return func(_ Source, _ map[string]string, base http.RoundTripper) (Signer, error) {
		ctx := context.WithValue(context.Background(), oauth2.HTTPClient, signInServiceClient(base))
		credentials, err := googleCredentials(ctx, settings.CredentialsFile)
		if err != nil {
			return nil, err
		}
		return googleSigner{tokens: credentials.TokenSource}, nil
	}, nil
}

func googleCredentials(ctx context.Context, file string) (*google.Credentials, error) {
	if file == "" {
		credentials, err := google.FindDefaultCredentials(ctx, googleScope)
		if err != nil {
			return nil, fmt.Errorf("find Google application default credentials: %w", err)
		}
		return credentials, nil
	}
	data, err := os.ReadFile(file) //nolint:gosec // G304: the user names the credentials file.
	if err != nil {
		return nil, fmt.Errorf("read credentials_file: %w", err)
	}
	var declared struct {
		Type google.CredentialsType `json:"type"`
	}
	if json.Unmarshal(data, &declared) != nil || !slices.Contains(googleFileTypes, declared.Type) {
		return nil, fmt.Errorf("credentials_file %s is not a service_account, external_account "+
			"or impersonated_service_account file", file)
	}
	credentials, err := google.CredentialsFromJSONWithType(ctx, data, declared.Type, googleScope)
	if err != nil {
		return nil, fmt.Errorf("load credentials_file %s: %w", file, err)
	}
	return credentials, nil
}

// googleSigner adds a Google access token to each request. Google's library
// renews the token, and a request cannot cancel that. So Sign stops waiting
// when the request is cancelled, and the renewal ends by itself within
// requestTimeout.
type googleSigner struct {
	tokens oauth2.TokenSource
}

func (g googleSigner) Sign(request *http.Request) error {
	type result struct {
		token *oauth2.Token
		err   error
	}
	done := make(chan result, 1)
	go func() {
		token, err := g.tokens.Token()
		done <- result{token, err}
	}()
	select {
	case <-request.Context().Done():
		return &fetch.SignInError{
			Err: fmt.Errorf("get Google access token: %w", request.Context().Err()),
		}
	case r := <-done:
		if r.err != nil {
			failure := fmt.Errorf("get Google access token: %w", r.err)
			return &fetch.SignInError{Err: markRefused(endpointRefused(r.err), failure)}
		}
		request.Header.Set("Authorization", "Bearer "+r.token.AccessToken)
		return nil
	}
}
