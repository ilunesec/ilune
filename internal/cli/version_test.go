package cli

import "testing"

// A build without a commit or date prints only the version.
func TestVersionText(t *testing.T) {
	tests := []struct {
		name, version, commit, commitDate, want string
	}{
		{name: "unstamped", version: "dev", want: "dev"},
		{name: "commit only", version: "0.1.0", commit: "0123abc", want: "0.1.0 (commit 0123abc)"},
		{
			name: "date only", version: "0.1.0", commitDate: "2026-11-21T20:00:00Z",
			want: "0.1.0 (committed 2026-11-21T20:00:00Z)",
		},
		{
			name: "stamped", version: "0.1.0", commit: "0123abc", commitDate: "2026-11-21T20:00:00Z",
			want: "0.1.0 (commit 0123abc, committed 2026-11-21T20:00:00Z)",
		},
	}
	for _, tt := range tests {
		if got := VersionText(tt.version, tt.commit, tt.commitDate); got != tt.want {
			t.Errorf("%s: VersionText = %q, want %q", tt.name, got, tt.want)
		}
	}
}
