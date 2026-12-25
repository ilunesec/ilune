// Command licenses writes the license texts of the third-party code that Ilune ships.
//
// It reads the output of `pnpm licenses list --prod --json`, run in web/, from standard input, and
// writes the file to standard output:
//
//	cd web && pnpm licenses list --prod --json |
//		go -C ../tools run ./licenses >../THIRD_PARTY_LICENSES.txt
//
// It covers the Go modules and the standard library built into ilune and ilune-server, the web
// app's packages, fonts and logos. It writes nothing and fails if a license is missing, unknown or
// not allowed.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// project is one piece of third-party work and the files that state its terms.
type project struct {
	section string
	name    string
	version string
	// declared is the license the package's own metadata names. Only npm packages have one.
	declared string
	files    []textFile
}

type textFile struct {
	path string
	text string
}

const (
	sectionStd   = "Go standard library"
	sectionGo    = "Go modules"
	sectionWeb   = "Web app packages"
	sectionFonts = "Fonts"
)

func main() {
	if err := run(context.Background(), os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "licenses:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, npmList io.Reader, out io.Writer) error {
	root, err := repositoryRoot(ctx)
	if err != nil {
		return err
	}
	web := os.DirFS(filepath.Join(root, "web", "src"))
	logos, err := logoSources(web)
	if err != nil {
		return err
	}
	fonts, err := fontProjects(web)
	if err != nil {
		return err
	}
	npm, err := npmProjects(npmList)
	if err != nil {
		return err
	}
	goCode, err := goProjects(ctx, root, releaseTargets)
	if err != nil {
		return err
	}
	text, err := render(slices.Concat(goCode, npm, fonts), logos)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(out, text); err != nil {
		return fmt.Errorf("write the license file: %w", err)
	}
	return nil
}

// repositoryRoot is the folder above the tools module, which this command must run in.
func repositoryRoot(ctx context.Context) (string, error) {
	mod, err := goOutput(ctx, ".", nil, "env", "GOMOD")
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(strings.TrimSpace(mod))
	if filepath.Base(dir) != "tools" {
		return "", errors.New("run it in the tools module: go -C tools run ./licenses")
	}
	return filepath.Dir(dir), nil
}

// readText reads a file from fsys with Unix line endings and one final newline.
func readText(fsys fs.FS, name string) (string, error) {
	data, err := fs.ReadFile(fsys, name)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", name, err)
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	return strings.TrimRight(text, "\n") + "\n", nil
}
