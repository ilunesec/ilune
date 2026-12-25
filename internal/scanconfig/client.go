package scanconfig

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"time"

	"github.com/ilunesec/ilune/sdk/fetch"
)

// requestTimeout limits how long one request can take, including reading the
// response.
const requestTimeout = 60 * time.Second

// loginClient sends an authentication method's sign-in requests. It refuses a
// host that is not in the source's hosts setting. Sign-in requests carry the
// secret, so a reviewer must be able to see in hosts where it goes.
func loginClient(p Source, base http.RoundTripper) *http.Client {
	return signInServiceClient(&listedHostsTransport{source: p, base: base})
}

// signInServiceClient sends sign-in requests to any host, even one that is not
// in the source's hosts setting. Only three authentication methods use it
// directly:
//
//   - azure signs in to Microsoft Entra ID (see entraHost)
//   - google signs in where the Google credentials say
//   - aws signs in where the AWS configuration says
//
// It does not follow redirects, because a redirect could send the secret to
// another host.
func signInServiceClient(base http.RoundTripper) *http.Client {
	return &http.Client{
		Transport: base, Timeout: requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// listedHostsTransport refuses a request unless it uses https and goes to a
// host in the source's hosts setting.
type listedHostsTransport struct {
	source Source
	base   http.RoundTripper
}

func (l *listedHostsTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if err := l.source.checkRequest(request); err != nil {
		if request.Body != nil {
			_ = request.Body.Close() // The request was never sent.
		}
		return nil, err
	}
	return l.base.RoundTrip(request)
}

// Client returns the HTTP client for reading the source. It signs every
// request, and refuses a host that is not in the source's hosts setting.
// Requests go through base, or through http.DefaultTransport if base is nil.
func (p Source) Client(signer Signer, base http.RoundTripper) *http.Client {
	base = p.transport(base)
	return &http.Client{
		Timeout:   requestTimeout,
		Transport: &guardedTransport{source: p, signer: signer, base: base},
	}
}

// guardedTransport is the only place where a signer adds a credential to a
// request. Redirects go through it too, so a redirect cannot take the
// credential to a host that is not allowed.
type guardedTransport struct {
	source Source
	signer Signer
	base   http.RoundTripper
}

func (g *guardedTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if err := g.source.checkRequest(request); err != nil {
		return nil, err
	}
	host := request.URL.Hostname()
	signed := request.Clone(request.Context())
	if err := g.signer.Sign(signed); err != nil {
		return nil, fmt.Errorf("sign in for %q with source %q: %w",
			host, g.source.Key, err)
	}
	return g.base.RoundTrip(signed)
}

// checkRequest refuses a request unless it uses https and goes to a host in the
// source's hosts setting.
func (p Source) checkRequest(request *http.Request) error {
	host := request.URL.Hostname()
	if request.URL.Scheme != "https" {
		return fmt.Errorf("refused %s request to %q: only https is allowed",
			request.URL.Scheme, host)
	}
	if !p.AllowsHost(host) {
		return fmt.Errorf("refused request to %q: source %q only allows %v",
			host, p.Key, p.Hosts)
	}
	return nil
}

// transport returns the transport for the source's requests and for signing in.
// It trusts the source's CA file. If a redirect's Location is not a valid URL,
// the request fails with an error that does not show the Location. A few
// sign-ins do not use it, such as an Azure managed identity, because the SDK
// has its own.
func (p Source) transport(base http.RoundTripper) http.RoundTripper {
	return fetch.CheckLocations(p.trusting(base))
}

// trusting makes base trust the source's CA file as well as the system's
// certificates. It returns base unchanged if there is no CA file, or if base is
// not an *http.Transport, as in some tests. If base is nil, it uses
// http.DefaultTransport.
func (p Source) trusting(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	plain, ok := base.(*http.Transport)
	if p.roots == nil || !ok {
		return base
	}
	trusting := plain.Clone()
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if trusting.TLSClientConfig != nil {
		config = trusting.TLSClientConfig.Clone()
	}
	config.RootCAs = p.roots
	trusting.TLSClientConfig = config
	return trusting
}
