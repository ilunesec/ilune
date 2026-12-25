package scanconfig

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"golang.org/x/oauth2"

	"github.com/ilunesec/ilune/sdk/fetch"
)

// errSignInDown is the error for a sign-in host that does not resolve.
var errSignInDown = &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{
	Err: "no such host", Name: "login.example.test", IsNotFound: true,
}}

type failingTokens struct{}

func (failingTokens) Token(context.Context, string) (string, error) { return "", errSignInDown }

type failingGoogleTokens struct{}

func (failingGoogleTokens) Token() (*oauth2.Token, error) { return nil, errSignInDown }

// Without the mark, Ilune would report the source as unreachable.
func TestSignInFailuresOutsideTheSourceAreMarked(t *testing.T) {
	signers := map[string]Signer{
		"azure":  &bearerSigner{tokens: failingTokens{}},
		"google": googleSigner{tokens: failingGoogleTokens{}},
		"aws": &awsSigner{credentials: aws.CredentialsProviderFunc(
			func(context.Context) (aws.Credentials, error) { return aws.Credentials{}, errSignInDown },
		)},
		"oauth2 elsewhere": failingOAuth2("login.example.test"),
	}
	for name, signer := range signers {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
			"https://secretsmanager.eu-west-1.amazonaws.com/", nil)
		if err != nil {
			t.Fatal(err)
		}
		err = signer.Sign(request)
		if !errors.As(err, new(*fetch.SignInError)) || !errors.As(err, new(*net.DNSError)) {
			t.Errorf("%s: Sign error = %v, want a SignInError that keeps its cause", name, err)
		}
	}
}

// stalledGoogleTokens never answers until the test ends.
type stalledGoogleTokens struct{ done <-chan struct{} }

func (s stalledGoogleTokens) Token() (*oauth2.Token, error) {
	<-s.done
	return nil, errSignInDown
}

// If a Google sign-in takes longer than the request can wait, the sign-in
// failed, not the source.
func TestStalledGoogleSignInIsMarked(t *testing.T) {
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.test/", nil)
	if err != nil {
		t.Fatal(err)
	}
	err = googleSigner{tokens: stalledGoogleTokens{done: done}}.Sign(request)
	if !errors.As(err, new(*fetch.SignInError)) || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Sign error = %v, want a SignInError for the deadline", err)
	}
}

// failingOAuth2 returns a signer whose token endpoint does not resolve.
func failingOAuth2(tokenHost string) *oauth2Signer {
	return &oauth2Signer{
		fetch:     func(context.Context) (*oauth2.Token, error) { return nil, errSignInDown },
		tokenHost: tokenHost,
	}
}

// If the token endpoint shares the source's host, the source itself is failing.
func TestOAuth2SignInOnTheSourceIsNotMarked(t *testing.T) {
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
		"https://secrets.example.test/api/v1/secrets", nil)
	if err != nil {
		t.Fatal(err)
	}
	err = failingOAuth2("secrets.example.test").Sign(request)
	if err == nil || errors.As(err, new(*fetch.SignInError)) {
		t.Errorf("Sign error = %v, want an unmarked failure", err)
	}
}
