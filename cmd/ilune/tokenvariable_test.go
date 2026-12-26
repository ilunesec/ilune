package main

import (
	"io/fs"
	"os"
	"path"
	"strings"
	"testing"
)

// unreadTokenVariables look like token variables, but nothing reads them. A page or starter that
// names one gives people a setting that does nothing.
var unreadTokenVariables = []string{"ILUNE_API_TOKEN", "ILUNE_SCANNER_TOKEN"}

// localOnly reports whether name is a local setting or secret of a checkout, which git ignores.
// Only the scanner's user may be able to read its secrets.
func localOnly(name string) bool {
	if name == "deploy/.env" {
		return true
	}
	dir, base := path.Split(name)
	return dir == "deploy/scanner/" && base != ".gitignore" && base != "ilune.example.yaml" &&
		base != "start.sh"
}

// skip passes over a file, or a folder and everything in it.
func skip(entry fs.DirEntry) error {
	if entry.IsDir() {
		return fs.SkipDir
	}
	return nil
}

// The docs, the README, the Compose files and examples, and the web UI's starters name only
// the token variable the scanner and ilune upload read.
func TestNoPageNamesAnUnreadTokenVariable(t *testing.T) {
	root := os.DirFS("../..")
	for _, dir := range []string{"README.md", "docs", "deploy", "web/src"} {
		err := fs.WalkDir(root, dir, func(name string, entry fs.DirEntry, err error) error {
			switch {
			case err != nil:
				return err
			case localOnly(name):
				return skip(entry)
			case entry.IsDir():
				return nil
			}
			content, err := fs.ReadFile(root, name)
			if err != nil {
				return err
			}
			for _, unread := range unreadTokenVariables {
				if strings.Contains(string(content), unread) {
					t.Errorf("%s names %s; name ILUNE_TOKEN or ILUNE_TOKEN_FILE", name, unread)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("reading %s: %v", dir, err)
		}
	}
}
