package azure

import (
	"cmp"
	"fmt"

	"github.com/ilunesec/ilune/record"
)

// vaultContents reads one unit, which is one kind of object in one vault. An
// unreadable vault then leaves only its own units incomplete. It also gets a
// warning with the error's details, which the reason code does not have.
func (s *scan) vaultContents(v vault, c collection) error {
	err := s.listVault(v, c)
	if err == nil || s.Fatal(err) {
		return err
	}
	if warnErr := s.Warn(record.Warning{
		Code: "vault_unreadable", Unit: vaultUnit(c.unitID, v), Count: 1,
		Message: fmt.Sprintf("could not read the %s of vault %s: %v", c.object, v.Name, err),
	}); warnErr != nil {
		return warnErr
	}
	return err
}

// listVault records one kind of object in a vault. An entry is recorded even if
// its details cannot be read. If they are only missing, one warning gives the
// count. Any other error leaves the unit incomplete.
func (s *scan) listVault(v vault, c collection) error {
	host, err := s.vaultHost(v)
	if err != nil {
		return err
	}
	var tally vaultTally
	err = s.listPages(v, host, c, &tally)
	if warnErr := s.warnDetails(v, c, tally.missed); warnErr != nil {
		return warnErr
	}
	if warnErr := s.warnUnjudged(v, c, tally); warnErr != nil {
		return warnErr
	}
	return cmp.Or(err, tally.missed.failed)
}

// vaultTally counts what to warn about after listing a vault: entries with
// missing details, and entries whose access Ilune could not work out.
type vaultTally struct {
	missed        detailMisses
	unjudged      int
	firstUnjudged string
}

// addUnjudged counts entries without access scopes. Only a role that Ilune could
// not judge leaves an entry without them, because every other entry has at
// least its vault.
func (t *vaultTally) addUnjudged(entry record.SecretEntry) {
	if entry.AccessScopes != nil {
		return
	}
	if t.unjudged == 0 {
		t.firstUnjudged = entry.DisplayName
	}
	t.unjudged++
}

// warnUnjudged warns on the entries' own unit, because the role_assignments
// unit may not be scanned. The unit stays complete, because every entry is
// recorded and only who can reach it is unknown.
func (s *scan) warnUnjudged(v vault, c collection, tally vaultTally) error {
	if tally.unjudged == 0 {
		return nil
	}
	return s.Warn(record.Warning{
		Code: "entry_access_unknown", Unit: vaultUnit(c.unitID, v),
		Count: tally.unjudged,
		Message: fmt.Sprintf("%d %s in vault %s, the first %s, are in the scope of a role "+
			"assignment whose role definition Ilune could not read, so Ilune does not work out "+
			"who can get into them", tally.unjudged, c.object, v.Name, tally.firstUnjudged),
	})
}

// detailMisses counts the entries with missing details. It also keeps the first
// such error, and the first read error of any other kind.
type detailMisses struct {
	count  int
	first  error
	failed error
}

func (m *detailMisses) add(err error) {
	if !detailsMissing(err) {
		m.failed = cmp.Or(m.failed, err)
		return
	}
	if m.count == 0 {
		m.first = err
	}
	m.count++
}

// warnDetails warns about entries without key or certificate details, for
// example when Ilune may list them but not get them. The unit stays complete,
// because every entry is there and the details are optional.
func (s *scan) warnDetails(v vault, c collection, missed detailMisses) error {
	if missed.count == 0 {
		return nil
	}
	return s.Warn(record.Warning{
		Code: "entry_details_unreadable", Unit: vaultUnit(c.unitID, v),
		Count: missed.count,
		Message: fmt.Sprintf("could not read the details of %d %s in vault %s: %v",
			missed.count, c.object, v.Name, missed.first),
	})
}
