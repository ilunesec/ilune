package main

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
)

const header = `Third-party licenses

Ilune is licensed under Apache-2.0. Its binaries, container images and web app also hold the
third-party work listed here, under the licenses below. One file covers every binary and image, so
an entry may not be part of the one you have.
`

var rule = strings.Repeat("=", 80)

// render returns the license file. It reports every project with a license problem at once.
func render(projects []project, logos string) (string, error) {
	sections := []string{sectionStd, sectionGo, sectionWeb, sectionFonts}
	slices.SortFunc(projects, func(a, b project) int {
		return cmp.Or(
			cmp.Compare(slices.Index(sections, a.section), slices.Index(sections, b.section)),
			cmp.Compare(a.name, b.name), cmp.Compare(a.version, b.version))
	})
	var out strings.Builder
	var problems []error
	out.WriteString(header)
	section := ""
	for _, p := range projects {
		ids, err := p.licenses()
		if err != nil {
			problems = append(problems, err)
			continue
		}
		if p.section != section {
			section = p.section
			fmt.Fprintf(&out, "\n%s\n%s\n%s\n", rule, strings.ToUpper(section), rule)
		}
		title := strings.TrimSpace(p.name + " " + p.version)
		fmt.Fprintf(&out, "\n%s\n%s\nLicense: %s\n%s\n", rule, title, ids, rule)
		for _, file := range p.files {
			fmt.Fprintf(&out, "\n--- %s ---\n\n%s", file.path, file.text)
		}
	}
	fmt.Fprintf(&out, "\n%s\nLOGOS\n%s\n\n%s", rule, rule, logos)
	return out.String(), errors.Join(problems...)
}

// licenses returns the license IDs of a project's license files. A notice file is passed on but
// states no license.
func (p project) licenses() (string, error) {
	who := strings.TrimSpace(p.section + ": " + p.name + " " + p.version)
	if p.declared != "" && !declaredAllowed(p.declared) {
		return "", fmt.Errorf("%s declares license %q, which is not allowed: "+
			"replace the dependency", who, p.declared)
	}
	var all []string
	for _, file := range p.files {
		if isNotice(file.path) {
			continue
		}
		ids, err := fileLicenses(file)
		if err != nil {
			return "", fmt.Errorf("%s: %w", who, err)
		}
		all = append(all, ids...)
	}
	if len(all) == 0 {
		return "", fmt.Errorf("%s has no license file: find out its terms, then replace the "+
			"dependency or ask its authors to add one", who)
	}
	slices.Sort(all)
	return strings.Join(slices.Compact(all), " AND "), nil
}

func fileLicenses(file textFile) ([]string, error) {
	ids, term := classify(file.text)
	if term != "" {
		return nil, fmt.Errorf("%s has terms that are not allowed (%q): replace the dependency",
			file.path, term)
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("%s is not a license that tools/licenses knows: read it, then "+
			"replace the dependency, or teach classify.go an allowed license", file.path)
	}
	for _, id := range ids {
		if !slices.Contains(allowed, id) {
			return nil, fmt.Errorf("%s is %s, which is not allowed: replace the dependency",
				file.path, id)
		}
	}
	return ids, nil
}
