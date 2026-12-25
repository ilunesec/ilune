package scanconfig_test

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"

	"github.com/ilunesec/ilune/internal/scanconfig"
)

// fuzzEnvironment holds the variables that ${VAR} references can use.
var fuzzEnvironment = map[string]string{
	"ILUNE_TOKEN": "t", "ENTRA_TENANT_ID": "1111", "VAULT_ENV": "staging",
	"HOST": "vault.example.com", "TENANT": "1111", "REGION": "eu", "ENV": "prod",
}

// docExample matches a YAML block in the docs.
var docExample = regexp.MustCompile("(?s)```yaml\n(.*?)```")

// lineBreak matches every line break that the YAML decoder counts. The decoder
// also counts NEL, LS and PS, which most editors do not.
var lineBreak = regexp.MustCompile("\r\n|[\r\n\u0085\u2028\u2029]")

// scanConfigSeeds returns the files that the tests parse, the example in
// deploy/, and the examples in the docs and set-up pages of the connectors.
func scanConfigSeeds(tb testing.TB) []string {
	tb.Helper()
	seeds := []string{validFile, schemaFixtureBase, "", "---\n", "sources: {}\n", "a: [\n"}
	example, err := os.ReadFile(filepath.Join("..", "..", "deploy", "scanner",
		"ilune.example.yaml"))
	if err != nil {
		tb.Fatalf("read the example configuration: %v", err)
	}
	seeds = append(seeds, string(example))
	repository := os.DirFS(filepath.Join("..", ".."))
	var pages []string
	for _, pattern := range []string{"docs/connect/*.md", "connectors/*/SETUP.md"} {
		matched, err := fs.Glob(repository, pattern)
		if err != nil || len(matched) == 0 {
			tb.Fatalf("find the connector pages %s: %v", pattern, err)
		}
		pages = append(pages, matched...)
	}
	for _, page := range pages {
		data, err := fs.ReadFile(repository, page)
		if err != nil {
			tb.Fatalf("read %s: %v", page, err)
		}
		for _, match := range docExample.FindAllSubmatch(data, -1) {
			if bytes.Contains(match[1], []byte("integration:")) {
				seeds = append(seeds, string(match[1]))
			}
		}
	}
	return seeds
}

// FuzzParse checks that, for any file, Parse:
//
//   - does not panic
//   - gives the same answer twice
//   - lists the problems in file order
//   - refuses the file exactly when a problem is an error
//
// A file that Parse accepts must name known integrations, allow each host that
// it lists and match the published JSON Schema.
func FuzzParse(f *testing.F) {
	for _, seed := range scanConfigSeeds(f) {
		f.Add(seed)
	}
	schema := compileSchema(f)
	opts := options()
	opts.LookupEnv = func(name string) (string, bool) {
		value, set := fuzzEnvironment[name]
		return value, set
	}
	f.Fuzz(func(t *testing.T, content string) {
		file, problems, err := scanconfig.Parse("ilune.yaml", []byte(content), opts)
		_, again, errAgain := scanconfig.Parse("ilune.yaml", []byte(content), opts)
		if !reflect.DeepEqual(problems, again) || (err == nil) != (errAgain == nil) {
			t.Fatalf("two parses differ:\n%v\n%v", problems, again)
		}
		checkProblems(t, content, problems, err)
		if err != nil {
			return
		}
		checkAccepted(t, file)
		if accepted, read := schemaVerdict(schema, content); read && !accepted {
			t.Fatalf("Parse accepted a file the JSON Schema refuses:\n%s", content)
		}
	})
}

// decoderText returns content as the YAML decoder reads it, so that both find
// the same line breaks. The decoder reads a file with a UTF-16 byte order mark
// as UTF-16.
func decoderText(content string) string {
	var order binary.ByteOrder
	switch {
	case strings.HasPrefix(content, "\xff\xfe"):
		order = binary.LittleEndian
	case strings.HasPrefix(content, "\xfe\xff"):
		order = binary.BigEndian
	default:
		return content
	}
	units := make([]uint16, 0, len(content)/2)
	for i := 2; i+1 < len(content); i += 2 {
		units = append(units, order.Uint16([]byte(content[i:i+2])))
	}
	return string(utf16.Decode(units))
}

// checkProblems checks the order and form of the problems. err must list them
// exactly when one of them is an error.
func checkProblems(t *testing.T, content string, problems []scanconfig.Problem, err error) {
	t.Helper()
	// YAML can report a problem one line past the end of the file.
	maxLine := len(lineBreak.FindAllStringIndex(decoderText(content), -1)) + 2
	hasError := false
	for i, problem := range problems {
		hasError = hasError || problem.Severity == scanconfig.SeverityError
		if problem.Message == "" || problem.Line < 0 || problem.Line > maxLine ||
			problem.Column < 0 {
			t.Fatalf("problem %d is malformed or past line %d: %+v", i, maxLine, problem)
		}
		if problem.Severity != scanconfig.SeverityError &&
			problem.Severity != scanconfig.SeverityWarning {
			t.Fatalf("problem %d has severity %q", i, problem.Severity)
		}
		if i > 0 && slices.Compare([]int{problems[i-1].Line, problems[i-1].Column},
			[]int{problem.Line, problem.Column}) > 0 {
			t.Fatalf("problems are out of order: %+v before %+v", problems[i-1], problem)
		}
	}
	var invalid *scanconfig.InvalidError
	switch {
	case hasError && !errors.As(err, &invalid):
		t.Fatalf("a file with errors got %v, want an *InvalidError", err)
	case hasError && !reflect.DeepEqual(invalid.Problems, problems):
		t.Fatalf("the error lists other problems than Parse returned")
	case !hasError && err != nil:
		t.Fatalf("a file without errors was refused: %v", err)
	}
}

// checkAccepted checks that every source in an accepted file is complete, names
// a known integration and can reach the hosts that it lists. The server address
// must be one that ilune upload would use.
func checkAccepted(t *testing.T, file scanconfig.File) {
	t.Helper()
	for key, source := range file.Sources {
		_, known := integrations[source.Integration]
		if source.Key != key || source.Name == "" || !known || source.Credential.Type == "" ||
			len(source.Hosts) == 0 {
			t.Fatalf("accepted an incomplete source %q: %+v", key, source)
		}
		for _, host := range source.Hosts {
			if !strings.HasPrefix(host, "*.") && !source.AllowsHost(host) {
				t.Fatalf("source %q lists host %q but does not allow it", key, host)
			}
		}
	}
	if server := file.Server; server != nil {
		if err := scanconfig.CheckServerAddress(server.URL, server.PlainHTTP); err != nil {
			t.Fatalf("accepted server.url %q: %v", server.URL, err)
		}
		if server.TokenVariable == "" {
			t.Fatal("accepted a server without a token variable")
		}
	}
}

// schemaVerdict reports whether the schema accepts a file. read is false if the
// file cannot be read as JSON, because YAML allows keys that JSON does not.
func schemaVerdict(schema *jsonschema.Schema, content string) (accepted, read bool) {
	var value any
	if yaml.Unmarshal([]byte(content), &value) != nil {
		return false, false
	}
	data, err := json.Marshal(value)
	if err != nil {
		return false, false
	}
	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return false, false
	}
	return schema.Validate(instance) == nil, true
}
