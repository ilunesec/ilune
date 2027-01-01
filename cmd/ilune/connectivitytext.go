package main

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/ilunesec/ilune/internal/cli"
)

// row is an address as it is printed, with the sources that found it so.
type row struct {
	address
	sources []string
}

// printed is where the text output goes, and what it has shown, so that its second part repeats
// nothing.
type printed struct {
	to          io.Writer
	rows, notes map[string]bool
}

func newPrinted(to io.Writer) *printed {
	return &printed{to: to, rows: map[string]bool{}, notes: map[string]bool{}}
}

// section lists, for people, the addresses and notes of results that were not shown before. An
// address that sources found differently names its sources. It returns "" if nothing is new.
func (p *printed) section(results []checkResult) string {
	later := len(p.rows)+len(p.notes) > 0
	rows, notes := gather(results)
	times := map[string]int{}
	for _, r := range rows {
		times[r.Address]++
	}
	rows = slices.DeleteFunc(rows, func(r *row) bool { return p.rows[r.key()] })
	for _, r := range rows {
		p.rows[r.key()] = true
	}
	if slices.ContainsFunc(rows, func(r *row) bool { return r.Proxied }) {
		notes = append(notes, "The proxy looks up the names of the addresses marked "+
			"\"through the proxy\", not this machine")
	}
	if len(rows) > 0 {
		notes = append(notes, "Connected means only that the address answered. A key vault's "+
			"firewall or a missing permission can still stop the scanner; the results below show it")
	}
	notes = slices.DeleteFunc(notes, func(note string) bool { return p.notes[note] })
	for _, note := range notes {
		p.notes[note] = true
	}
	if len(rows) == 0 && len(notes) == 0 {
		return ""
	}
	return formatSection(heading(rows, later), rows, times, notes)
}

// gather returns each address of results once, and each note once.
func gather(results []checkResult) ([]*row, []string) {
	var rows []*row
	var notes []string
	seen := map[string]*row{}
	for _, result := range results {
		if result.Connectivity == nil {
			continue
		}
		for _, a := range result.Connectivity.Addresses {
			next := &row{address: a}
			if seen[next.key()] == nil {
				seen[next.key()] = next
				rows = append(rows, next)
			}
			seen[next.key()].sources = append(seen[next.key()].sources, result.Source)
		}
		for _, note := range result.Connectivity.Notes {
			if !slices.Contains(notes, note) {
				notes = append(notes, note)
			}
		}
	}
	return rows, notes
}

// formatSection writes one part of the connectivity. times counts the different rows of each
// address, over both parts.
func formatSection(title string, rows []*row, times map[string]int, notes []string) string {
	width := 0
	for _, r := range rows {
		width = max(width, len(cli.EscapeControl(r.Address)))
	}
	var b strings.Builder
	b.WriteString(title + "\n")
	for _, r := range rows {
		fmt.Fprintf(&b, "  %-*s  %s", width, cli.EscapeControl(r.Address), r.text())
		if times[r.Address] > 1 {
			fmt.Fprintf(&b, " (source %s)", strings.Join(r.sources, ", "))
		}
		b.WriteByte('\n')
	}
	for _, note := range notes {
		fmt.Fprintf(&b, "  %s.\n", cli.EscapeControl(note))
	}
	return b.String() + "\n"
}

// heading names a part. A later one reads as the continuation of the first.
func heading(rows []*row, later bool) string {
	other := func(r *row) bool { return !strings.HasSuffix(r.Address, ".vault.azure.net") }
	switch {
	case !later:
		return "Connectivity"
	case len(rows) > 0 && !slices.ContainsFunc(rows, other):
		return "Connectivity of the key vaults"
	}
	return "Connectivity, continued"
}

func (r *row) key() string { return r.Address + " " + r.text() }

// text is an address's state as ilune check prints it.
func (a address) text() string {
	text := strings.ReplaceAll(a.Status, "_", " ")
	if a.Proxied {
		text += " (through the proxy)"
	}
	if a.Detail != "" {
		text += ": " + a.Detail
	}
	return text
}
