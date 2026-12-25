package main

import (
	"bufio"
	"fmt"
	"io"
	"time"

	"github.com/ilunesec/ilune/connectors/entra"
	"github.com/ilunesec/ilune/record"
)

// units lists the coverage units of a scan, in the order it writes them, with the parts that belong
// to each.
var units = []struct {
	unit  record.Unit
	parts []part
}{
	{"applications/tenant", []part{
		partApplications, partAppCredentials, partAppOwners, partTrusts,
	}},
	{"service_principals/tenant", []part{
		partPrincipals, partPrincipalCredentials, partInstances, partPrincipalOwners,
	}},
	{"app_permissions/tenant", []part{partAppRoles}},
	{"directory_roles/tenant", []part{partDirectoryRoles}},
	{"delegated_grants/tenant", []part{partDelegated}},
	{"sign_in_activity/tenant", []part{partSignIns}},
	{"credential_activity/tenant", []part{partCredentialUse}},
}

// draws are how each part's records are drawn.
var draws = map[part]func(g *generator, i int, f fate) record.Line{
	partApplications: (*generator).application,
	partPrincipals:   (*generator).principal,
	partAppCredentials: func(g *generator, i int, f fate) record.Line {
		return g.credential(partAppCredentials, i, f)
	},
	partPrincipalCredentials: func(g *generator, i int, f fate) record.Line {
		return g.credential(partPrincipalCredentials, i, f)
	},
	partAppOwners: func(g *generator, i int, f fate) record.Line {
		return g.owner(partAppOwners, i, f)
	},
	partPrincipalOwners: func(g *generator, i int, f fate) record.Line {
		return g.owner(partPrincipalOwners, i, f)
	},
	partTrusts:         func(g *generator, i int, f fate) record.Line { return g.trust(i, f) },
	partInstances:      func(g *generator, i int, f fate) record.Line { return g.instance(i, f) },
	partAppRoles:       func(g *generator, i int, f fate) record.Line { return g.appRole(i, f) },
	partDirectoryRoles: func(g *generator, i int, f fate) record.Line { return g.directoryRole(i, f) },
	partDelegated:      func(g *generator, i int, f fate) record.Line { return g.delegated(i, f) },
	partSignIns:        func(g *generator, i int, f fate) record.Line { return g.signIn(i, f) },
	partCredentialUse:  func(g *generator, i int, f fate) record.Line { return g.credentialUse(i, f) },
}

// written counts what a scan wrote.
type written struct {
	records map[record.Type]int
	total   int
}

// writeScan writes scan number scan (1 or 2) of the shape as a record stream: a header, every
// unit's records followed by its complete coverage, then the trailer. Records are written as
// they are drawn, so memory stays flat whatever the size.
func writeScan(w io.Writer, s shape, scan int, base time.Time) (written, error) {
	c, err := s.counts()
	if err != nil {
		return written{}, err
	}
	g := &generator{shape: s, counts: c, scan: scan, base: base}
	buffered := bufio.NewWriterSize(w, 1<<20)
	enc := record.NewEncoder(buffered)
	if err := enc.Encode(header(s)); err != nil {
		return written{}, err
	}
	out := written{records: map[record.Type]int{}}
	coverage := make([]record.Assertion, 0, len(units))
	for _, u := range units {
		if err := g.writeUnit(enc, u.parts, &out); err != nil {
			return out, err
		}
		assertion := record.Assertion{Unit: u.unit, Status: record.StatusComplete}
		line := record.Coverage{Type: record.TypeCoverage, Assertion: assertion}
		if err := enc.Encode(line); err != nil {
			return out, err
		}
		coverage = append(coverage, assertion)
	}
	trailer := record.Trailer{
		Type: record.TypeTrailer, Records: out.records, Coverage: coverage,
		FinishedAt: time.Now().UTC(), Outcome: record.OutcomeComplete,
	}
	if err := enc.Encode(trailer); err != nil {
		return out, err
	}
	return out, flush(buffered)
}

func header(s shape) record.Header {
	scope := make([]record.Unit, len(units))
	for i, u := range units {
		scope[i] = u.unit
	}
	return record.Header{
		Type: record.TypeHeader, Schema: record.SchemaVersion,
		Connector: record.ConnectorInfo{ID: "entra", Version: entra.Version},
		Runtime:   "loadtest", Source: map[string]string{"tenant_id": s.tenant()}, Scope: scope,
		StartedAt: time.Now().UTC(),
	}
}

func flush(w *bufio.Writer) error {
	if err := w.Flush(); err != nil {
		return fmt.Errorf("write the scan: %w", err)
	}
	return nil
}

func (g *generator) writeUnit(enc *record.Encoder, parts []part, out *written) error {
	for _, p := range parts {
		for i := range g.counts.size(g.scan, p) {
			f := g.shape.fateOf(g.scan, p, i)
			if f == gone {
				continue
			}
			line := draws[p](g, i, f)
			if err := enc.Encode(line); err != nil {
				return err
			}
			out.records[line.LineType()]++
			out.total++
		}
	}
	return nil
}
