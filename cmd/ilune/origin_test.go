package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/ilunesec/ilune/record"
)

func environment(values map[string]string) func(string) string {
	return func(name string) string { return values[name] }
}

func host(name string) func() (string, error) {
	return func() (string, error) { return name, nil }
}

func TestScanOriginReadsTheCIJob(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"outside CI", nil, ""},
		{
			"GitHub Actions",
			map[string]string{
				"GITHUB_SERVER_URL": "https://github.com", "GITHUB_REPOSITORY": "acme/infra",
				"GITHUB_RUN_ID": "123",
			},
			"https://github.com/acme/infra/actions/runs/123",
		},
		{
			"GitHub Actions without a run ID",
			map[string]string{"GITHUB_SERVER_URL": "https://github.com", "GITHUB_REPOSITORY": "a/b"},
			"",
		},
		{
			"GitLab",
			map[string]string{"CI_JOB_URL": "https://gitlab.example/g/p/-/jobs/9"},
			"https://gitlab.example/g/p/-/jobs/9",
		},
		{
			"Azure Pipelines",
			map[string]string{
				"SYSTEM_COLLECTIONURI": "https://dev.azure.com/acme/", "SYSTEM_TEAMPROJECT": "Infra Team",
				"BUILD_BUILDID": "42",
			},
			"https://dev.azure.com/acme/Infra%20Team/_build/results?buildId=42",
		},
		{"a job link that is not http", map[string]string{"CI_JOB_URL": "file:///etc/passwd"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := scanOrigin(environment(tt.env), host("agent-1"))
			want := &record.ScanOrigin{Hostname: "agent-1", CIJobURL: tt.want}
			if got == nil || *got != *want {
				t.Errorf("scanOrigin = %+v, want %+v", got, want)
			}
		})
	}
}

func TestScanOriginLeavesOutWhatItCannotReport(t *testing.T) {
	failed := func() (string, error) { return "", errors.New("no host name") }
	if got := scanOrigin(environment(nil), failed); got != nil {
		t.Errorf("scanOrigin without a host name or CI job = %+v, want nil", got)
	}
	for _, name := range []string{"bad host", strings.Repeat("h", 256), ""} {
		got := scanOrigin(environment(map[string]string{"CI_JOB_URL": "https://ci.example/1"}),
			host(name))
		want := record.ScanOrigin{CIJobURL: "https://ci.example/1"}
		if got == nil || *got != want {
			t.Errorf("scanOrigin with host name %q = %+v, want %+v", name, got, want)
		}
	}
}
