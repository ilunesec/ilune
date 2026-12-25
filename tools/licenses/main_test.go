package main

import (
	"context"
	"encoding/json"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

const (
	mit = "Permission is hereby granted, free of charge, to any person obtaining a copy.\n" +
		"The above copyright notice and this permission notice shall be included.\n"
	gpl  = "GNU GENERAL PUBLIC LICENSE\n  Version 3, 29 June 2007\n"
	bsd2 = "Redistribution and use in source and binary forms are permitted.\n" +
		"Redistributions in binary form must reproduce the above notice.\n"
	bsd3 = bsd2 + "Do not use our names to endorse or promote products.\n"
)

func repository(t *testing.T) string {
	t.Helper()
	root, err := repositoryRoot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// npmList writes a pnpm license list with several made-up packages in several groups, because
// Go reads the groups in a random order.
func npmList(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "LICENSE"), []byte(mit), 0o600); err != nil {
		t.Fatal(err)
	}
	groups := map[string][]npmPackage{}
	for _, suffix := range strings.Split("a b c d e f g h", " ") {
		groups[suffix] = []npmPackage{{
			Name: "made-up-" + suffix, Versions: []string{"1.0.0"}, Paths: []string{dir},
			License: "MIT",
		}}
	}
	list, err := json.Marshal(groups)
	if err != nil {
		t.Fatal(err)
	}
	return string(list)
}

func generate(t *testing.T, list string) string {
	t.Helper()
	var out strings.Builder
	if err := run(context.Background(), strings.NewReader(list), &out); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// Every module that a shipped binary says it holds must be in the file. The binaries are built for
// each platform that ships, so a module that only one of them needs counts too.
func TestEveryModuleInTheBinariesIsListed(t *testing.T) {
	root, text := repository(t), generate(t, npmList(t))
	dependency := regexp.MustCompile(`(?m)^\tdep\t(\S+)\t(\S+)`)
	for _, target := range releaseTargets {
		binary := filepath.Join(t.TempDir(), target.command)
		env := []string{"GOOS=" + target.goos, "GOARCH=" + target.goarch, "CGO_ENABLED=0"}
		if _, err := goOutput(context.Background(), root, env,
			"build", "-o", binary, "./cmd/"+target.command); err != nil {
			t.Fatal(err)
		}
		info, err := goOutput(context.Background(), root, nil, "version", "-m", binary)
		if err != nil {
			t.Fatal(err)
		}
		found := dependency.FindAllStringSubmatch(info, -1)
		if len(found) == 0 {
			t.Fatalf("%v: go version -m names no modules: %s", target, info)
		}
		for _, module := range found {
			if !strings.Contains(text, "\n"+module[1]+" "+module[2]+"\nLicense: ") {
				t.Errorf("%v: %s %s is not listed", target, module[1], module[2])
			}
		}
	}
}

// This needs the web app's packages, so it is skipped where `pnpm install` has not run.
func TestEveryProductionPackageIsListed(t *testing.T) {
	web := filepath.Join(repository(t), "web")
	if _, err := os.Stat(filepath.Join(web, "node_modules")); err != nil {
		t.Skip("web/node_modules is missing: run pnpm install in web/")
	}
	cmd := exec.CommandContext(context.Background(),
		"corepack", "pnpm", "licenses", "list", "--prod", "--json")
	cmd.Dir = web
	list, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	text := generate(t, string(list))
	manifest, err := fs.ReadFile(os.DirFS(web), "package.json")
	if err != nil {
		t.Fatal(err)
	}
	var dependencies struct{ Dependencies map[string]string }
	if err := json.Unmarshal(manifest, &dependencies); err != nil {
		t.Fatal(err)
	}
	if len(dependencies.Dependencies) == 0 {
		t.Fatal("web/package.json names no dependencies")
	}
	for name, version := range dependencies.Dependencies {
		if !strings.Contains(text, "\n"+name+" "+version+"\nLicense: ") {
			t.Errorf("%s %s is not listed", name, version)
		}
	}
}

func TestTheOutputIsTheSameEveryTime(t *testing.T) {
	list := npmList(t)
	first := generate(t, list)
	for range 3 {
		if generate(t, list) != first {
			t.Fatal("two runs on the same input gave different files")
		}
	}
	wanted := []string{
		"IBM Plex Mono", "IBM Plex Sans", "Source logos", "thesvg.org", "made-up-h 1.0.0",
	}
	for _, want := range wanted {
		if !strings.Contains(first, want) {
			t.Errorf("the file lacks %q", want)
		}
	}
}

func TestReleaseTargetsMatchGoReleaser(t *testing.T) {
	data, err := fs.ReadFile(os.DirFS(repository(t)), ".goreleaser.yaml")
	if err != nil {
		t.Fatal(err)
	}
	builds, _, found := strings.Cut(string(data), "\narchives:")
	if !found {
		t.Fatal("no archives section")
	}
	// A build tag or an exclusion would change what is compiled.
	for _, key := range []string{"tags:", "ignore:", "targets:"} {
		if strings.Contains(builds, key) {
			t.Errorf(".goreleaser.yaml now sets %s; releaseTargets must follow it", key)
		}
	}
	list := func(block, key string) []string {
		match := regexp.MustCompile(key + `: \[(.*)\]`).FindStringSubmatch(block)
		if match == nil {
			t.Fatalf("no %s in %s", key, block)
		}
		return strings.Split(match[1], ", ")
	}
	var want []target
	for _, block := range strings.Split(builds, "- id: ")[1:] {
		command, _, _ := strings.Cut(block, "\n")
		for _, goos := range list(block, "goos") {
			for _, goarch := range list(block, "goarch") {
				want = append(want, target{command, goos, goarch})
			}
		}
	}
	if !slices.Equal(releaseTargets, want) {
		t.Errorf("releaseTargets = %v, .goreleaser.yaml builds %v", releaseTargets, want)
	}
}

// The standard library holds copies of a few golang.org/x modules. go list names no module for
// them, so the file shows only Go's own license. That is enough while theirs have the same text.
func TestCodeCopiedIntoTheStandardLibraryHasGosLicense(t *testing.T) {
	out, err := goOutput(context.Background(), repository(t), nil, "env", "GOROOT")
	if err != nil {
		t.Fatal(err)
	}
	goroot := os.DirFS(strings.TrimSpace(out))
	want, err := readText(goroot, "LICENSE")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	err = fs.WalkDir(goroot, "src/vendor", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !isLicenseFile(entry.Name()) {
			return err
		}
		found++
		got, err := readText(goroot, name)
		if err == nil && got != want {
			t.Errorf("%s differs from Go's license: add its text to the file", name)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if found == 0 {
		t.Error("found no license files in src/vendor")
	}
}

func TestNestedLicenseAndNoticeFilesAreFound(t *testing.T) {
	module := fstest.MapFS{
		"LICENSE":                  {Data: []byte("top\r\n")},
		"NOTICE.txt":               {Data: []byte("notice")},
		"internal/COPYING":         {Data: []byte("middle")},
		"internal/pkg/LICENSE.md":  {Data: []byte("nested")},
		"internal/pkg/license.go":  {Data: []byte("package pkg")},
		"internal/other/LICENSE":   {Data: []byte("not compiled in")},
		"internal/pkg/licenses/ok": {Data: []byte("a folder")},
	}
	files := map[string]string{}
	if err := addLicenseFiles(module, "internal/pkg", files); err != nil {
		t.Fatal(err)
	}
	want := []string{"LICENSE", "NOTICE.txt", "internal/COPYING", "internal/pkg/LICENSE.md"}
	if got := slices.Sorted(maps.Keys(files)); !slices.Equal(got, want) {
		t.Errorf("files = %q, want %q", got, want)
	}
	if files["LICENSE"] != "top\n" {
		t.Errorf("line endings were kept: %q", files["LICENSE"])
	}
}

func TestLicensesThatFail(t *testing.T) {
	cases := map[string]struct {
		declared string
		files    []textFile
		want     string
	}{
		"no file":       {want: "has no license file"},
		"only a notice": {files: []textFile{{"NOTICE", mit}}, want: "has no license file"},
		"not allowed":   {files: []textFile{{"LICENSE", gpl}}, want: "not allowed"},
		"added terms": {
			files: []textFile{{"LICENSE", mit + "Commons Clause condition"}}, want: "not allowed",
		},
		"unknown": {files: []textFile{{"LICENSE", "Do what you like."}}, want: "is not a license"},
		"unknown beside a known one": {
			files: []textFile{{"LICENSE", mit}, {"sub/LICENSE", "Ask first."}},
			want:  "sub/LICENSE is not a license",
		},
		"declared": {
			declared: "MIT OR GPL-3.0", files: []textFile{{"LICENSE", mit}}, want: "declares license",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			p := project{
				section: sectionGo, name: "example.com/bad", version: "v1.0.0",
				declared: c.declared, files: c.files,
			}
			_, err := render([]project{p}, "")
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error = %v, want %q", err, c.want)
			}
			if !strings.Contains(err.Error(), "example.com/bad v1.0.0") {
				t.Errorf("the error does not name the module: %v", err)
			}
		})
	}
}

func TestLicensesThatAreRecognised(t *testing.T) {
	for text, want := range map[string]string{
		mit:  "MIT",
		bsd2: "BSD-2-Clause",
		bsd3: "BSD-3-Clause",
		"Apache License\n Version 2.0, January 2004\n" + mit: "Apache-2.0 MIT",
	} {
		ids, term := classify(text)
		if got := strings.Join(ids, " "); got != want || term != "" {
			t.Errorf("classify(%q) = %q, %q, want %q", text, got, term, want)
		}
	}
}

func TestNPMListsThatFail(t *testing.T) {
	for name, list := range map[string]string{
		"empty input":       "",
		"no packages":       "{}",
		"not installed":     `{"MIT":[{"name":"a","versions":["1"],"paths":["/no/such/folder"]}]}`,
		"versions mismatch": `{"MIT":[{"name":"a","versions":[],"paths":["x"]}]}`,
	} {
		if _, err := npmProjects(strings.NewReader(list)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestFontsAndLogosNeedALicense(t *testing.T) {
	web := fstest.MapFS{
		"fonts/OFL-Made-Up.txt":    {Data: []byte("SIL Open Font License, Version 1.1")},
		"fonts/made-up-400.woff2":  {},
		"logos/SOURCES.txt":        {Data: []byte("a.svg set / a MIT a\nc.svg set trademark c\n")},
		"logos/a.svg":              {},
		"logos/c.svg":              {},
		"logos/LICENSE-theSVG.txt": {Data: []byte(mit)},
	}
	if _, err := fontProjects(web); err != nil {
		t.Fatal(err)
	}
	if _, err := logoSources(web); err != nil {
		t.Fatal(err)
	}
	failsWith := func(files fs.FS, check func(fs.FS) error, want string) {
		t.Helper()
		if err := check(files); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error = %v, want %q", err, want)
		}
	}
	web["fonts/other-400.woff"] = &fstest.MapFile{}
	failsWith(web, func(f fs.FS) error { _, err := fontProjects(f); return err }, "other-400.woff")
	logos := func(f fs.FS) error { _, err := logoSources(f); return err }
	web["logos/b.png"] = &fstest.MapFile{}
	failsWith(web, logos, "logos/b.png")
	web["logos/SOURCES.txt"] = &fstest.MapFile{
		Data: []byte("a.svg set GPL-3.0 a\nb.png set MIT b\nc.svg set trademark c\n"),
	}
	failsWith(web, logos, "GPL-3.0")
	for text, want := range map[string]string{"": "is not a license", gpl: "not allowed"} {
		web["logos/LICENSE-theSVG.txt"] = &fstest.MapFile{Data: []byte(text)}
		failsWith(web, logos, want)
	}
	delete(web, "logos/LICENSE-theSVG.txt")
	failsWith(web, logos, "LICENSE-theSVG.txt")
}
