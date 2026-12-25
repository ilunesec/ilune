package cli

import "strings"

// VersionText is the output of --version. It adds the commit and its date if
// the build set them.
func VersionText(version, commit, commitDate string) string {
	var details []string
	if commit != "" {
		details = append(details, "commit "+commit)
	}
	if commitDate != "" {
		details = append(details, "committed "+commitDate)
	}
	if len(details) == 0 {
		return version
	}
	return version + " (" + strings.Join(details, ", ") + ")"
}
