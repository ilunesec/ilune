package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
)

// npmPackage is one entry of `pnpm licenses list --json`. Versions and Paths correspond.
type npmPackage struct {
	Name     string
	Versions []string
	Paths    []string
	License  string
}

func npmProjects(list io.Reader) ([]project, error) {
	var byLicense map[string][]npmPackage
	if err := json.NewDecoder(list).Decode(&byLicense); err != nil {
		return nil, fmt.Errorf("read the pnpm license list from standard input "+
			"(pnpm licenses list --prod --json, after pnpm install): %w", err)
	}
	var projects []project
	for _, packages := range byLicense {
		for _, pkg := range packages {
			found, err := pkg.projects()
			if err != nil {
				return nil, err
			}
			projects = append(projects, found...)
		}
	}
	if len(projects) == 0 {
		return nil, errors.New("the pnpm license list names no packages")
	}
	return projects, nil
}

func (pkg npmPackage) projects() ([]project, error) {
	if len(pkg.Versions) != len(pkg.Paths) {
		return nil, fmt.Errorf("pnpm lists %d versions of %s but %d folders",
			len(pkg.Versions), pkg.Name, len(pkg.Paths))
	}
	projects := make([]project, 0, len(pkg.Paths))
	for i, dir := range pkg.Paths {
		files := map[string]string{}
		if err := addLicenseFiles(os.DirFS(dir), ".", files); err != nil {
			return nil, fmt.Errorf("npm package %s (run pnpm install): %w", pkg.Name, err)
		}
		p := project{
			section: sectionWeb, name: pkg.Name, version: pkg.Versions[i], declared: pkg.License,
		}
		for name, text := range files {
			p.files = append(p.files, textFile{path: name, text: text})
		}
		slices.SortFunc(p.files, func(a, b textFile) int { return strings.Compare(a.path, b.path) })
		projects = append(projects, p)
	}
	return projects, nil
}

// fontProjects returns one project for each OFL-<name>.txt in web/src/fonts. Any other file there
// is a font, and fails the run without such a license file.
func fontProjects(web fs.FS) ([]project, error) {
	licenses, err := fs.Glob(web, "fonts/OFL-*.txt")
	if err != nil {
		return nil, fmt.Errorf("list the font licenses: %w", err)
	}
	var projects []project
	var prefixes []string
	for _, file := range licenses {
		text, err := readText(web, file)
		if err != nil {
			return nil, err
		}
		name := strings.TrimSuffix(strings.TrimPrefix(path.Base(file), "OFL-"), ".txt")
		prefixes = append(prefixes, strings.ToLower(name)+"-")
		projects = append(projects, project{
			section: sectionFonts, name: strings.ReplaceAll(name, "-", " "),
			files: []textFile{{path: path.Base(file), text: text}},
		})
	}
	return projects, checkFonts(web, prefixes)
}

func checkFonts(web fs.FS, prefixes []string) error {
	fonts, err := fs.Glob(web, "fonts/*")
	if err != nil {
		return fmt.Errorf("list the fonts: %w", err)
	}
	for _, font := range fonts {
		if path.Ext(font) == ".txt" {
			continue
		}
		covered := slices.ContainsFunc(prefixes, func(prefix string) bool {
			return strings.HasPrefix(path.Base(font), prefix)
		})
		if !covered {
			return fmt.Errorf("font %s has no license: add web/src/fonts/OFL-<name>.txt", font)
		}
	}
	return nil
}

// logoSources returns web/src/logos/SOURCES.txt and the license of theSVG, which most logos come
// from, after checking the logos.
func logoSources(web fs.FS) (string, error) {
	sources, err := readText(web, "logos/SOURCES.txt")
	if err != nil {
		return "", err
	}
	theSVG, err := readText(web, "logos/LICENSE-theSVG.txt")
	if err != nil {
		return "", err
	}
	if _, err := fileLicenses(textFile{path: "logos/LICENSE-theSVG.txt", text: theSVG}); err != nil {
		return "", err
	}
	return sources + "\n--- LICENSE-theSVG.txt ---\n\n" + theSVG, checkLogos(web, sources)
}

// trademark marks a logo without an open license. Ilune shows it only to identify its owner's
// service.
const trademark = "trademark"

// checkLogos fails unless every logo has a row in SOURCES.txt with an allowed license, or marked as
// a trademark. A row starts with the file name and ends with the license and the integration. Every
// file in the folder that is not a .txt file is a logo.
func checkLogos(web fs.FS, sources string) error {
	licenses := map[string]string{}
	for line := range strings.Lines(sources) {
		if fields := strings.Fields(line); len(fields) >= 3 {
			licenses[fields[0]] = fields[len(fields)-2]
		}
	}
	logos, err := fs.Glob(web, "logos/*")
	if err != nil {
		return fmt.Errorf("list the logos: %w", err)
	}
	for _, logo := range logos {
		if path.Ext(logo) == ".txt" {
			continue
		}
		license := licenses[path.Base(logo)]
		if license != trademark && !slices.Contains(allowed, license) {
			return fmt.Errorf("logo %s has license %q: give it a row in web/src/logos/SOURCES.txt "+
				"with an allowed license or %q, or remove it", logo, license, trademark)
		}
	}
	return nil
}
