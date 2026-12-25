package main

import (
	"net/url"
	"strings"

	"github.com/ilunesec/ilune/record"
)

// scanOrigin returns where this scan runs, for the stream's header. That is the host name and,
// inside a CI job, a link to the job. It leaves out a value that the record schema would refuse, so
// the origin never makes a scan fail. It returns nil if neither value is known.
func scanOrigin(getenv func(string) string, hostname func() (string, error)) *record.ScanOrigin {
	var origin record.ScanOrigin
	if host, err := hostname(); err == nil {
		if (record.ScanOrigin{Hostname: host}).Validate() == nil {
			origin.Hostname = host
		}
	}
	if link := ciJobURL(getenv); (record.ScanOrigin{CIJobURL: link}).Validate() == nil {
		origin.CIJobURL = link
	}
	if origin == (record.ScanOrigin{}) {
		return nil
	}
	return &origin
}

// ciJobURL returns a link to the CI job that runs this process. It knows GitHub Actions, GitLab
// CI/CD and Azure Pipelines, and returns "" anywhere else.
func ciJobURL(getenv func(string) string) string {
	server, repository, run := getenv("GITHUB_SERVER_URL"), getenv("GITHUB_REPOSITORY"),
		getenv("GITHUB_RUN_ID")
	if server != "" && repository != "" && run != "" {
		return strings.TrimSuffix(server, "/") + "/" + repository + "/actions/runs/" +
			url.PathEscape(run)
	}
	if job := getenv("CI_JOB_URL"); job != "" {
		return job
	}
	collection, project, build := getenv("SYSTEM_COLLECTIONURI"), getenv("SYSTEM_TEAMPROJECT"),
		getenv("BUILD_BUILDID")
	if collection != "" && project != "" && build != "" {
		return strings.TrimSuffix(collection, "/") + "/" + url.PathEscape(project) +
			"/_build/results?buildId=" + url.QueryEscape(build)
	}
	return ""
}
