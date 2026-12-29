package scanconfig

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/endpointcreds"

	"github.com/ilunesec/ilune/sdk/fetch"
)

// AuthMethodAWS signs requests with AWS Signature Version 4.
const AuthMethodAWS = "aws"

// TypeAWSDefault uses AWS's standard credential chain: environment variables,
// shared config and credentials files (including SSO and assumed roles), web
// identity tokens, and container or instance roles. profile selects a profile
// from the shared files. If it is empty, AWS's default applies.
const TypeAWSDefault = "aws_default"

type awsSettings struct {
	Profile string `yaml:"profile"`
}

var awsTypes = map[string]credentialType{
	TypeAWSDefault: {
		authMethod: AuthMethodAWS, parse: parseAWSDefault,
		settings: []field{{name: "profile"}},
	},
}

func parseAWSDefault(c Credential) (buildSigner, error) {
	settings, err := decodeSettings[awsSettings](c)
	if err != nil {
		return nil, err
	}
	return func(_ Source, _ map[string]string, base http.RoundTripper) (Signer, error) {
		// This client does not follow redirects. A redirect could send a
		// sign-in secret, such as X-Amz-Security-Token, to another host. The
		// container credentials provider ignores WithHTTPClient, so it needs
		// the client in its own options.
		client := signInServiceClient(base)
		options := []func(*config.LoadOptions) error{
			config.WithHTTPClient(client),
			config.WithEndpointCredentialOptions(func(o *endpointcreds.Options) {
				o.HTTPClient = client
			}),
		}
		if settings.Profile != "" {
			options = append(options, config.WithSharedConfigProfile(settings.Profile))
		}
		loaded, err := config.LoadDefaultConfig(context.Background(), options...)
		if err != nil {
			return nil, fmt.Errorf("load AWS configuration: %w", err)
		}
		if loaded.Credentials == nil {
			return nil, fmt.Errorf("%s: AWS found no credentials", c.Type)
		}
		return &awsSigner{
			credentials: aws.NewCredentialsCache(loaded.Credentials), signer: v4.NewSigner(),
			now: time.Now,
		}, nil
	}, nil
}

type awsSigner struct {
	credentials aws.CredentialsProvider
	signer      *v4.Signer
	now         func() time.Time
}

// Sign reads the service and region from the host name, such as
// secretsmanager.eu-west-1.amazonaws.com, and signs the request for them.
func (a *awsSigner) Sign(request *http.Request) error {
	service, region, err := awsEndpoint(request.URL.Hostname())
	if err != nil {
		return err
	}
	payload, err := payloadHash(request)
	if err != nil {
		return err
	}
	credentials, err := a.credentials.Retrieve(request.Context())
	if err != nil {
		failure := fmt.Errorf("get AWS credentials: %w", err)
		return &fetch.SignInError{Err: markRefused(awsRefused(err), failure)}
	}
	err = a.signer.SignHTTP(request.Context(), credentials, request, payload, service, region, a.now())
	if err != nil {
		return fmt.Errorf("sign AWS request: %w", err)
	}
	return nil
}

// awsRefused reports whether AWS answered a sign-in request and refused it. AWS
// refuses with 401 or 403. It also uses these for some failures that pass, which
// its library knows. It uses 400 for more of them, so 400 is tried again.
func awsRefused(err error) bool {
	var answer interface {
		error
		HTTPStatusCode() int
	}
	if !errors.As(err, &answer) {
		return false
	}
	status := answer.HTTPStatusCode()
	return (status == http.StatusUnauthorized || status == http.StatusForbidden) &&
		retry.IsErrorRetryables(retry.DefaultRetryables).IsErrorRetryable(err) != aws.TrueTernary
}

func awsEndpoint(host string) (service, region string, err error) {
	labels := strings.Split(host, ".")
	if len(labels) < 4 || labels[len(labels)-2] != "amazonaws" {
		return "", "", fmt.Errorf("refused to sign for %q: not a regional AWS endpoint such as "+
			"secretsmanager.eu-west-1.amazonaws.com", host)
	}
	if labels[len(labels)-1] == "cn" {
		labels = labels[:len(labels)-1]
	}
	return labels[0], labels[1], nil
}

// payloadHash hashes a copy of the body, so that the original can still be
// sent.
func payloadHash(request *http.Request) (string, error) {
	digest := sha256.New()
	if request.GetBody != nil {
		body, err := request.GetBody()
		if err != nil {
			return "", fmt.Errorf("read AWS request body: %w", err)
		}
		defer body.Close() //nolint:errcheck // A copy of an in-memory body.
		if _, err := io.Copy(digest, body); err != nil {
			return "", fmt.Errorf("read AWS request body: %w", err)
		}
	} else if request.Body != nil && request.Body != http.NoBody {
		return "", fmt.Errorf("refused to sign an AWS request whose body cannot be reread")
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}
