package fetch

import (
	"net/http"
	"strings"
)

// NextLink returns the URL of the next page from a response's Link header
// (RFC 8288), as GitLab and GitHub send it, or "" on the last page.
func NextLink(header http.Header) string {
	for _, value := range header.Values("Link") {
		for link := range strings.SplitSeq(value, ",") {
			target, params, ok := strings.Cut(link, ";")
			if !ok {
				continue
			}
			for param := range strings.SplitSeq(params, ";") {
				name, rel, _ := strings.Cut(strings.TrimSpace(param), "=")
				if name == "rel" && strings.Trim(rel, `"`) == "next" {
					return strings.Trim(strings.TrimSpace(target), "<>")
				}
			}
		}
	}
	return ""
}
