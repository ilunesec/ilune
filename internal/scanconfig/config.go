// Package scanconfig loads the scanner configuration (ilune.yaml) and builds the
// HTTP client that a connector uses.
//
// The file is defined on the machine that runs the scan. Each source entry says
// how to sign in, and limits the credential to one integration, to certain
// hosts and to certain settings. Settings that come from anywhere else can
// choose an entry by its key, but can never widen those limits.
package scanconfig

import (
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/ilunesec/ilune/sdk"
)

// Variable is the environment variable that gives the file's path when --config
// is not set.
const Variable = "ILUNE_CONFIG"

// File is a scanner configuration.
type File struct {
	// Server is the control plane. It is nil when the file has no server
	// section.
	Server *Server
	// Sources holds the source entries by key.
	Sources map[string]Source
}

// Server is the control plane a scanner uploads to and reports to.
type Server struct {
	URL string
	// PlainHTTP allows http to any host. It is for a control plane on a private
	// network, such as a Docker Compose network. The token crosses that network
	// unencrypted.
	PlainHTTP bool
	// TokenVariable is the environment variable that holds the API token. Ilune
	// reads the token only when it sends it.
	TokenVariable string
}

// Source is one system to scan, as described in the file.
type Source struct {
	// Key selects the entry with --source. It also names the scan file,
	// <key>.ndjson.
	Key string
	// Name is the source's name in Ilune. It is the key, unless the entry sets a
	// name.
	Name string
	// Integration is the only integration that can use the entry.
	Integration string
	Credential  Credential
	// Hosts lists the only hosts that can get the credential. Signing in to
	// Microsoft Entra ID, Google or AWS can also use their own sign-in hosts. A
	// pattern such as "*.vault.azure.net" allows any host directly under that
	// domain, for sources whose hosts are only found during a scan.
	Hosts []string
	// Settings are the integration's settings. If a scan also gives one of
	// them, the two values must match.
	Settings map[string]string
	// CAFile is a PEM file of certificate authorities to trust as well as the
	// system's. It is for sources with a private CA, such as a Kubernetes
	// cluster.
	CAFile string
	// Env is the kind of environment that the source belongs to, such as
	// production. It is empty if the entry does not set one.
	Env string

	// roots holds the system's certificates plus those in CAFile. It is nil if
	// there is no CAFile.
	roots *x509.CertPool
}

// Credential says how to sign in to a source. Type is the credential type,
// which also decides the authentication method. A credential never holds a
// secret. It names the file or environment variable that does.
type Credential struct {
	Type string
	// node holds the settings as written in the file. Each credential type
	// decodes its own.
	node yaml.Node
}

// Options are what Load and Parse need besides the file.
type Options struct {
	// Integrations are the integrations that a source can use, by ID.
	Integrations map[string]sdk.Metadata
	// LookupEnv looks up the variables in ${VAR} references. If it is nil, no
	// variable is set.
	LookupEnv func(string) (string, bool)
}

// Severity says whether a problem makes the file invalid.
type Severity string

// Only an error makes the file invalid.
const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
)

// Problem is one problem in the file. Line or Column is 0 when it is not known.
type Problem struct {
	Line     int      `json:"line"`
	Column   int      `json:"column"`
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
}

// At formats the problem as path:line:column: severity: message.
func (p Problem) At(path string) string {
	switch {
	case p.Line == 0:
		return fmt.Sprintf("%s: %s: %s", path, p.Severity, p.Message)
	case p.Column == 0:
		return fmt.Sprintf("%s:%d: %s: %s", path, p.Line, p.Severity, p.Message)
	}
	return fmt.Sprintf("%s:%d:%d: %s: %s", path, p.Line, p.Column, p.Severity, p.Message)
}

// InvalidError reports a file with at least one error.
type InvalidError struct {
	Path     string
	Problems []Problem
}

// Error lists every error in the file, one per line.
func (e *InvalidError) Error() string {
	lines := []string{e.Path + " is not valid:"}
	for _, problem := range e.Problems {
		if problem.Severity == SeverityError {
			lines = append(lines, "  "+problem.At(e.Path))
		}
	}
	return strings.Join(lines, "\n")
}

// Path returns the path of the file to read. It uses flag if set, then the
// ILUNE_CONFIG environment variable, then ~/.config/ilune/ilune.yaml.
func Path(flag string, getenv func(string) string) (string, error) {
	if flag != "" {
		return flag, nil
	}
	if path := getenv(Variable); path != "" {
		return path, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("find the home folder for ~/.config/ilune/ilune.yaml: %w; "+
			"pass --config or set %s", err, Variable)
	}
	return filepath.Join(home, ".config", "ilune", "ilune.yaml"), nil
}

// Load reads and validates the file at path. It returns every problem it finds,
// including warnings. If any of them is an error, it also returns an
// *InvalidError.
func Load(path string, opts Options) (File, []Problem, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the user chooses the file.
	if err != nil {
		return File{}, nil, fmt.Errorf("read the scanner configuration: %w", err)
	}
	return Parse(path, data, opts)
}

// Parse validates a file's content. path is used only in error messages.
func Parse(path string, data []byte, opts Options) (File, []Problem, error) {
	file, problems := parse(data, opts)
	for _, problem := range problems {
		if problem.Severity == SeverityError {
			return File{}, problems, &InvalidError{Path: path, Problems: problems}
		}
	}
	return file, problems, nil
}

// AllowsHost reports whether the credential can be sent to host. A pattern such
// as "*.example.com" allows a.example.com, but not example.com or
// a.b.example.com. Matching is case-insensitive.
func (p Source) AllowsHost(host string) bool {
	host = strings.ToLower(host)
	for _, entry := range p.Hosts {
		entry = strings.ToLower(entry)
		if entry == host {
			return true
		}
		domain, ok := strings.CutPrefix(entry, "*.")
		if !ok {
			continue
		}
		label, found := strings.CutSuffix(host, "."+domain)
		if found && label != "" && !strings.Contains(label, ".") {
			return true
		}
	}
	return false
}

// systemCertPool is a variable so that tests can make it fail.
var systemCertPool = x509.SystemCertPool

// loadRoots returns the system's certificates plus those in the file at path.
func loadRoots(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the user names the CA file.
	if err != nil {
		return nil, fmt.Errorf("read ca_file: %w", err)
	}
	roots, err := systemCertPool()
	if err != nil {
		return nil, fmt.Errorf("load the system certificates, which ca_file adds to: %w", err)
	}
	if !roots.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("ca_file %s holds no PEM certificates", path)
	}
	return roots, nil
}
