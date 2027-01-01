package scanconfig

import (
	"net/http"
	"net/url"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"
)

// ProbeClient returns a client for trying whether an address answers. It goes the way the
// source's requests go, through the same proxy, with the same CA file and time limit, follows no
// redirect, and adds no credential. listed makes it refuse a host that the source's hosts setting
// does not list. Requests go through base, or through http.DefaultTransport if base is nil.
func (p Source) ProbeClient(base http.RoundTripper, listed bool) *http.Client {
	if listed {
		return loginClient(p, p.transport(base))
	}
	return signInServiceClient(p.transport(base))
}

// SignInAddress returns the address of the service that the credential signs in at, if it is not
// one of the addresses that the source is read from. listed says that the hosts setting must name
// it. If Ilune signs in at an address that it cannot know, untested says so.
func (p Source) SignInAddress() (location *url.URL, listed bool, untested string) {
	switch p.Credential.Type {
	case TypeClientSecret, TypeClientCertificate, TypeWorkloadIdentity:
		return parsedAddress(cloud.AzurePublic.ActiveDirectoryAuthorityHost), false, ""
	case TypeManagedIdentity:
		return nil, false, "a managed identity gets its token from the machine or platform that " +
			"it runs on; the results below show whether it works"
	case TypeAzureCLI:
		return nil, false, "the Azure CLI signs in by itself, with its own proxy and certificate " +
			"settings; the results below show whether it works"
	case TypeAWSDefault, TypeGoogleDefault:
		return nil, false, "the sign-in addresses come from the cloud SDK's own configuration"
	}
	if _, ok := oauth2Types[p.Credential.Type]; ok {
		if settings, err := decodeSettings[oauth2Settings](p.Credential); err == nil {
			return parsedAddress(settings.TokenURL), true, ""
		}
	}
	return nil, false, ""
}

// parsedAddress returns nil for a value that is not a URL with a host. ilune validate refuses
// such a setting.
func parsedAddress(value string) *url.URL {
	location, err := url.Parse(value)
	if err != nil || location.Host == "" {
		return nil
	}
	return location
}
