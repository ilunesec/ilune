package store

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// testQueries are the queries that only tests call. Every other query must be called by the
// product. The dead code check skips generated code, so it does not see an unused query.
var testQueries = []string{"GetRecord", "ListRunEvents"}

func TestEveryQueryIsUsed(t *testing.T) {
	var queries strings.Builder
	files, err := filepath.Glob("queries/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		queries.WriteString(readFile(t, file))
	}
	names := regexp.MustCompile(`(?m)^-- name: (\w+)`).FindAllStringSubmatch(queries.String(), -1)
	if len(names) == 0 {
		t.Fatal("found no queries")
	}
	product := productCode(t, "../..")
	for _, match := range names {
		name := match[1]
		used := strings.Contains(product, "."+name+"(")
		switch onlyTests := slices.Contains(testQueries, name); {
		case !used && !onlyTests:
			t.Errorf("nothing calls the query %s: delete it from internal/store/queries", name)
		case used && onlyTests:
			t.Errorf("the product calls the query %s now: remove it from testQueries", name)
		}
	}
}

// productCode returns the Go code under root, without tests and the generated queries.
func productCode(t *testing.T, root string) string {
	t.Helper()
	var code strings.Builder
	for _, folder := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, folder),
			func(path string, entry fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if entry.IsDir() && filepath.ToSlash(path) == root+"/internal/store/db" {
					return fs.SkipDir
				}
				if strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
					code.WriteString(readFile(t, path))
				}
				return nil
			})
		if err != nil {
			t.Fatal(err)
		}
	}
	return code.String()
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}
