package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// target is one binary for one platform.
type target struct {
	command string
	goos    string
	goarch  string
}

// releaseTargets are the binaries .goreleaser.yaml builds. A test compares the two.
var releaseTargets = []target{
	{"ilune", "linux", "amd64"},
	{"ilune", "linux", "arm64"},
	{"ilune", "darwin", "amd64"},
	{"ilune", "darwin", "arm64"},
	{"ilune", "windows", "amd64"},
	{"ilune", "windows", "arm64"},
	{"ilune-server", "linux", "amd64"},
	{"ilune-server", "linux", "arm64"},
}

type goPackage struct {
	Dir    string
	Module *goModule
}

type goModule struct {
	Path    string
	Version string
	Dir     string
	Main    bool
	Replace *goModule
}

// licenseName matches the names that license and notice files have, such as LICENSE, LICENSE.txt,
// COPYING and NOTICE.
var licenseName = regexp.MustCompile(`(?i)^(licen[sc]e|copying|notice)([._-].*)?$`)

// sourceExtensions are file types that are code, even with a name such as license.go.
var sourceExtensions = []string{".go", ".js", ".ts", ".s", ".c", ".h"}

func isLicenseFile(name string) bool {
	return licenseName.MatchString(name) &&
		!slices.Contains(sourceExtensions, strings.ToLower(path.Ext(name)))
}

func isNotice(name string) bool {
	return strings.HasPrefix(strings.ToLower(path.Base(name)), "notice")
}

func goOutput(ctx context.Context, dir string, env []string, args ...string) (string, error) {
	//nolint:gosec // G204: the go command, with arguments from this program and its tests.
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("go %s: %w", strings.Join(args, " "), err)
	}
	return string(out), nil
}

// goProjects returns the standard library and every module compiled into any of the targets.
func goProjects(ctx context.Context, root string, targets []target) ([]project, error) {
	modules := map[string]map[string]string{}
	for _, t := range targets {
		if err := addTarget(ctx, root, t, modules); err != nil {
			return nil, fmt.Errorf("%s for %s/%s: %w", t.command, t.goos, t.goarch, err)
		}
	}
	std, err := standardLibrary(ctx, root)
	if err != nil {
		return nil, err
	}
	projects := []project{std}
	for _, key := range slices.Sorted(maps.Keys(modules)) {
		name, version, _ := strings.Cut(key, " ")
		p := project{section: sectionGo, name: name, version: version}
		for _, file := range slices.Sorted(maps.Keys(modules[key])) {
			p.files = append(p.files, textFile{path: file, text: modules[key][file]})
		}
		projects = append(projects, p)
	}
	return projects, nil
}

// addTarget adds the modules of one target's packages, and their license files, to modules.
// The environment matches the release build, so that build constraints choose the same files.
// The experimental tag only adds code. With it, one file covers releases and images built with it.
func addTarget(
	ctx context.Context, root string, t target, modules map[string]map[string]string,
) error {
	env := []string{"GOOS=" + t.goos, "GOARCH=" + t.goarch, "CGO_ENABLED=0", "GOWORK=off"}
	out, err := goOutput(ctx, root, env, "list", "-tags=experimental", "-deps",
		"-json=Dir,Module", "./cmd/"+t.command)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(strings.NewReader(out))
	for {
		var pkg goPackage
		if err := decoder.Decode(&pkg); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return fmt.Errorf("read the output of go list: %w", err)
		}
		if pkg.Module == nil || pkg.Module.Main {
			continue
		}
		if err := addPackage(pkg, modules); err != nil {
			return err
		}
	}
}

func addPackage(pkg goPackage, modules map[string]map[string]string) error {
	module := pkg.Module
	if module.Replace != nil {
		module = module.Replace
	}
	key := pkg.Module.Path + " " + module.Version
	if modules[key] == nil {
		modules[key] = map[string]string{}
	}
	rel, err := filepath.Rel(module.Dir, pkg.Dir)
	if err != nil {
		return fmt.Errorf("package %s is not inside module %s: %w", pkg.Dir, key, err)
	}
	return addLicenseFiles(os.DirFS(module.Dir), filepath.ToSlash(rel), modules[key])
}

// addLicenseFiles adds the license files in dir and in each folder above it, up to the module's
// root. Some modules hold other people's code in a subfolder, with its own license.
func addLicenseFiles(module fs.FS, dir string, files map[string]string) error {
	for {
		entries, err := fs.ReadDir(module, dir)
		if err != nil {
			return fmt.Errorf("list %s: %w", dir, err)
		}
		for _, entry := range entries {
			if entry.IsDir() || !isLicenseFile(entry.Name()) {
				continue
			}
			name := path.Join(dir, entry.Name())
			if files[name], err = readText(module, name); err != nil {
				return err
			}
		}
		if dir == "." {
			return nil
		}
		dir = path.Dir(dir)
	}
}

func standardLibrary(ctx context.Context, root string) (project, error) {
	out, err := goOutput(ctx, root, nil, "env", "GOROOT", "GOVERSION")
	if err != nil {
		return project{}, err
	}
	goroot, version, _ := strings.Cut(strings.TrimSpace(out), "\n")
	text, err := readText(os.DirFS(goroot), "LICENSE")
	if err != nil {
		return project{}, fmt.Errorf(
			"GOROOT %s has no license file; use a Go release from go.dev: %w", goroot, err)
	}
	return project{
		section: sectionStd, name: "Go", version: strings.TrimPrefix(version, "go"),
		files: []textFile{{path: "LICENSE", text: text}},
	}, nil
}
