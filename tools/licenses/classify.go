package main

import (
	"slices"
	"strings"
)

// allowed are the licenses that Ilune may ship.
var allowed = []string{
	"Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "CC0-1.0", "ISC", "MIT", "MPL-2.0", "OFL-1.1",
	"PostgreSQL", "public-domain",
}

// recognised maps a license to words that its text has. All the words of a row must be there.
var recognised = []struct {
	id    string
	words []string
}{
	{"Apache-2.0", []string{"apache license", "version 2.0, january 2004"}},
	{"Apache-2.0", []string{"licensed under the apache license, version 2.0"}},
	{"MIT", []string{
		"permission is hereby granted, free of charge, to any person obtaining",
		"the above copyright notice and this permission notice",
	}},
	{bsd, []string{
		"redistribution and use in source and binary forms",
		"redistributions in binary form must reproduce",
	}},
	{"ISC", []string{
		"permission to use, copy, modify, and/or distribute this software for any purpose " +
			"with or without fee is hereby granted, provided that",
	}},
	{"MPL-2.0", []string{"mozilla public license", "version 2.0", "covered software"}},
	{"OFL-1.1", []string{"sil open font license", "version 1.1"}},
	{"CC0-1.0", []string{"cc0 1.0 universal"}},
	{"PostgreSQL", []string{
		"permission to use, copy, modify, and distribute this software and its documentation " +
			"for any purpose, without fee",
	}},
	{"public-domain", []string{
		"this is free and unencumbered software released into the public domain",
	}},
}

// bsd stands for either BSD license until the text shows which one it is.
const bsd = "BSD"

// refused are words of terms that are not allowed. They are looked for even in a text that also
// has an allowed license. The GNU ones are the titles and grants, because the MPL names the GNU
// licenses without applying them.
var refused = []string{
	"version 2, june 1991", "version 2.1, february 1999", "version 3, 29 june 2007",
	"version 3, 19 november 2007", "under the terms of the gnu", "commons clause",
	"business source license", "server side public license", "elastic license",
	"noncommercial", "non-commercial", "advertising materials mentioning",
}

// classify returns the licenses a text holds, sorted. The second result is the first refused term
// in the text, or "". A text with no known license gives no licenses.
func classify(text string) ([]string, string) {
	words := strings.Join(strings.Fields(strings.ToLower(text)), " ")
	for _, term := range refused {
		if strings.Contains(words, term) {
			return nil, term
		}
	}
	var ids []string
	for _, rule := range recognised {
		if containsAll(words, rule.words) {
			ids = append(ids, name(rule.id, words))
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids), ""
}

func containsAll(text string, parts []string) bool {
	return !slices.ContainsFunc(parts, func(part string) bool {
		return !strings.Contains(text, part)
	})
}

func name(id, words string) string {
	switch {
	case id != bsd:
		return id
	case strings.Contains(words, "endorse or promote products"):
		return "BSD-3-Clause"
	default:
		return "BSD-2-Clause"
	}
}

// declaredAllowed reports whether every license named in an npm license expression is allowed.
func declaredAllowed(expression string) bool {
	words := strings.FieldsFunc(expression, func(r rune) bool {
		return r == ' ' || r == '(' || r == ')'
	})
	words = slices.DeleteFunc(words, func(word string) bool { return word == "AND" || word == "OR" })
	return len(words) > 0 && !slices.ContainsFunc(words, func(word string) bool {
		return !slices.Contains(allowed, word)
	})
}
