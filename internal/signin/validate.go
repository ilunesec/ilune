package signin

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxName      = 64
	maxClientID  = 256
	maxSecret    = 1024
	maxIssuer    = 2048
	maxListItems = 20
)

var (
	// Printable ASCII without spaces.
	printable  = regexp.MustCompile(`^[!-~]+$`)
	guid       = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
	domainName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	githubName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,37}[A-Za-z0-9])?$`)
)

// validate checks the settings and makes domain names lowercase. Its messages
// never contain the secret.
func validate(s Settings) error {
	problems := common(s)
	switch s.Type {
	case TypeEntra:
		problems = append(problems, entra(s)...)
	case TypeGoogle:
		problems = append(problems, google(s)...)
	case TypeGitHub:
		problems = append(problems, github(s)...)
	case TypeOIDC:
		problems = append(problems, oidc(s)...)
	case TypeLocal, TypeOther:
		problems = append(problems, fmt.Sprintf("type %q cannot be added; "+
			"use entra, google, github or oidc", s.Type))
	default:
		problems = append(problems, fmt.Sprintf("unknown type %q; "+
			"use entra, google, github or oidc", s.Type))
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalid, strings.Join(problems, "; "))
	}
	return nil
}

func common(s Settings) []string {
	problems := nameProblems(s.Name)
	if len(s.ClientID) > maxClientID || !printable.MatchString(s.ClientID) {
		problems = append(problems, fmt.Sprintf("client_id must be 1 to %d printable "+
			"characters without spaces", maxClientID))
	}
	if s.ClientSecret != "" && (len(s.ClientSecret) > maxSecret ||
		!printable.MatchString(s.ClientSecret)) {
		problems = append(problems, fmt.Sprintf("client_secret must be at most %d printable "+
			"characters without spaces", maxSecret))
	}
	return problems
}

// The name is shown on the sign-in button.
func nameProblems(name string) []string {
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > maxName ||
		strings.ContainsFunc(name, unicode.IsControl) {
		return []string{fmt.Sprintf("name must be 1 to %d characters, without control characters",
			maxName)}
	}
	return nil
}

// Entra ID, Google and GitHub all require a secret.
func secretRequired(s Settings) []string {
	if s.ClientSecret == "" {
		return []string{"client_secret is required for this provider"}
	}
	return nil
}

func only(s Settings, allowed ...string) []string {
	set := map[string]bool{
		"tenant_id":      s.TenantID != "",
		"hosted_domains": len(s.HostedDomains) > 0,
		"orgs":           len(s.Orgs) > 0,
		"issuer":         s.Issuer != "",
	}
	var problems []string
	for _, field := range []string{"tenant_id", "hosted_domains", "orgs", "issuer"} {
		if set[field] && !slices.Contains(allowed, field) {
			problems = append(problems, fmt.Sprintf("%s does not apply to a %s provider",
				field, s.Type))
		}
	}
	return problems
}

// "common", "organizations" and "consumers" would let any Microsoft account
// sign in, so one tenant is required.
func entra(s Settings) []string {
	problems := append(secretRequired(s), only(s, "tenant_id")...)
	switch tenant := strings.ToLower(s.TenantID); {
	case tenant == "common" || tenant == "organizations" || tenant == "consumers":
		problems = append(problems, "tenant_id must name your tenant: "+
			"common, organizations and consumers let any Microsoft account sign in")
	case !guid.MatchString(s.TenantID) && !domainName.MatchString(tenant):
		problems = append(problems, "tenant_id must be the tenant's ID (a GUID) "+
			"or one of its domain names")
	}
	return problems
}

func google(s Settings) []string {
	problems := append(secretRequired(s), only(s, "hosted_domains")...)
	return append(problems, domains(s.HostedDomains)...)
}

func domains(list []string) []string {
	if len(list) == 0 || len(list) > maxListItems {
		return []string{fmt.Sprintf("hosted_domains must list 1 to %d Google Workspace domains",
			maxListItems)}
	}
	for i, domain := range list {
		list[i] = strings.ToLower(strings.TrimSpace(domain))
		if !domainName.MatchString(list[i]) || len(list[i]) > 253 {
			return []string{fmt.Sprintf("hosted_domains[%d] is not a domain name", i)}
		}
	}
	return nil
}

func github(s Settings) []string {
	problems := append(secretRequired(s), only(s, "orgs")...)
	if len(s.Orgs) == 0 || len(s.Orgs) > maxListItems {
		return append(problems, fmt.Sprintf("orgs must list 1 to %d GitHub organizations",
			maxListItems))
	}
	for i, org := range s.Orgs {
		if !githubName.MatchString(org) {
			problems = append(problems, fmt.Sprintf("orgs[%d] is not a GitHub organization name",
				i))
		}
	}
	return problems
}

// An OIDC provider without a client secret is a public client, protected by
// PKCE.
func oidc(s Settings) []string {
	problems := only(s, "issuer")
	issuer, err := url.Parse(s.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil ||
		issuer.RawQuery != "" || issuer.Fragment != "" || len(s.Issuer) > maxIssuer {
		problems = append(problems, "issuer must be the provider's https issuer URL, "+
			"without a query or fragment")
	}
	return problems
}
