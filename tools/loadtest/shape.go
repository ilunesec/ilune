package main

import "fmt"

// shape is the size of the generated tenant and how a second scan differs from the first.
type shape struct {
	identities int
	records    int
	seed       uint64
}

// Shares of the identities and of the other records, roughly as a large Microsoft Entra ID
// tenant holds them: most records are application permission grants, owners and credentials.
const (
	applicationShare     = 0.35
	managedIdentityShare = 0.15
	peopleShare          = 0.20
	groupShare           = 0.02
	resourceAPIs         = 200
	appRoles             = 50
	directoryRoleCount   = 30
)

// Shares of the other records, by kind. The application permission grants get whatever rounding
// leaves, so the counts add up to shape.records exactly.
var recordShares = []struct {
	part  part
	share float64
}{
	{partAppCredentials, 0.09},
	{partPrincipalCredentials, 0.03},
	{partAppOwners, 0.09},
	{partPrincipalOwners, 0.09},
	{partTrusts, 0.02},
	{partInstances, 0.05},
	{partDirectoryRoles, 0.015},
	{partDelegated, 0.10},
	{partSignIns, 0.065},
	{partCredentialUse, 0.12},
}

// part is one kind of generated record. Each record is drawn from its part and index alone,
// so both scans hold the same record unless the second one changes or drops it.
type part int

const (
	partApplications part = iota
	partPrincipals
	partAppCredentials
	partPrincipalCredentials
	partAppOwners
	partPrincipalOwners
	partTrusts
	partInstances
	partAppRoles
	partDirectoryRoles
	partDelegated
	partSignIns
	partCredentialUse
)

// counts is how many records of each part a shape holds in its first scan.
type counts struct {
	applications, principals, managed, people, groups int
	parts                                             map[part]int
}

func (s shape) counts() (counts, error) {
	if s.identities < 10 || s.records < s.identities {
		return counts{}, fmt.Errorf("need at least 10 identities and as many other records as "+
			"identities; got %d and %d", s.identities, s.records)
	}
	// IDs carry the seed's low 32 bits, so a larger seed would repeat a smaller one's keys.
	if s.seed >= 1<<32 {
		return counts{}, fmt.Errorf("the seed must be below 2^32; got %d", s.seed)
	}
	c := counts{
		applications: int(float64(s.identities) * applicationShare),
		managed:      int(float64(s.identities) * managedIdentityShare),
		people:       max(20, int(float64(s.identities)*peopleShare)),
		groups:       max(20, int(float64(s.identities)*groupShare)),
		parts:        map[part]int{},
	}
	c.principals = s.identities - c.applications
	c.parts[partApplications], c.parts[partPrincipals] = c.applications, c.principals
	taken := 0
	for _, r := range recordShares {
		n := int(float64(s.records) * r.share)
		c.parts[r.part] = n
		taken += n
	}
	c.parts[partAppRoles] = s.records - taken
	c.clamp()
	return c, nil
}

// clamp limits the parts that need one identity or credential per record to what exists, and
// gives the rest to the application permission grants. Instances take the principals between the
// resource APIs and the managed identities. An object has at most maxOwners owners, so that its
// owners stay distinct among the people and groups.
func (c *counts) clamp() {
	resources := min(resourceAPIs, c.principals)
	limits := map[part]int{
		partInstances:       max(0, c.principals-c.managed-resources),
		partSignIns:         c.principals,
		partCredentialUse:   c.parts[partAppCredentials] + c.parts[partPrincipalCredentials],
		partAppOwners:       ownedObjects(c.applications) * maxOwners,
		partPrincipalOwners: ownedObjects(c.principals-c.managed) * maxOwners,
	}
	for p, limit := range limits {
		if extra := c.parts[p] - limit; extra > 0 {
			c.parts[p] = limit
			c.parts[partAppRoles] += extra
		}
	}
}

// maxOwners is the most owners one object has. It is no more than the smallest number of people or
// groups.
const maxOwners = 20

// ownedObjects is how many of n objects have owners. That is about six in seven.
func ownedObjects(n int) int {
	return max(1, n*6/7)
}

// Of the records of the first scan, the second drops goneShare and changes changedShare. The parts
// in growing also gain addedShare new records. The share that is dropped stays well under the
// deletion threshold, so the second scan reconciles.
const (
	goneShare    = 0.04
	changedShare = 0.05
	addedShare   = 0.01
)

// fate is what the second scan does with one record of the first.
type fate int

const (
	kept fate = iota
	changed
	gone
)

// fateOf decides, from the seed alone, what scan 2 does with record i of part p.
func (s shape) fateOf(scan int, p part, i int) fate {
	if scan < 2 {
		return kept
	}
	roll := s.rng(p+100, i).Float64()
	switch {
	case roll < goneShare:
		return gone
	case roll < goneShare+changedShare:
		return changed
	default:
		return kept
	}
}

// growing are the parts that scan 2 adds records to. Their records need no identity or credential
// of their own, and adding them gives no object more owners than it may have.
var growing = map[part]bool{
	partApplications: true, partPrincipals: true, partAppRoles: true, partDelegated: true,
}

// size is how many records of part p a scan draws, before dropping those that are gone.
func (c counts) size(scan int, p part) int {
	n := c.parts[p]
	if scan >= 2 && growing[p] {
		n += int(float64(n) * addedShare)
	}
	return n
}

// rng returns the random source for record i of part p. It is the same for both scans.
func (s shape) rng(p part, i int) *draw {
	return &draw{state: s.seed ^ stream(p, i)*0x9e3779b97f4a7c15}
}

// tenant is the synthetic tenant that the shape's records belong to. Each seed has a different one,
// so shapes with different seeds can be uploaded to one control plane, each to a separate source.
func (s shape) tenant() string {
	return fmt.Sprintf("10ad7e57-0000-4000-8000-%012x", s.seed&0xffffffffffff)
}

// guid makes a stable, unique, synthetic ID for object i of part p.
func (s shape) guid(p part, i int) string {
	return fmt.Sprintf("%08x-%04x-4000-8000-%012x", s.seed&0xffffffff, int(p), i)
}

// stream numbers record i of part p for its random source. Parts are fewer than 2^8 and
// indexes fewer than 2^40, so no two records share a number.
func stream(p part, i int) uint64 {
	if p < 0 || i < 0 {
		return 0
	}
	return uint64(p)<<40 | uint64(i)
}

// draw is SplitMix64, a small and fast random source. Its seed fixes the sequence, so the same seed
// draws the same records on every machine and Go version. It is for test data only.
type draw struct{ state uint64 }

func (d *draw) next() uint64 {
	d.state += 0x9e3779b97f4a7c15
	z := d.state
	z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
	z = (z ^ z>>27) * 0x94d049bb133111eb
	return z ^ z>>31
}

// Float64 returns a number in [0, 1).
func (d *draw) Float64() float64 {
	return float64(d.next()>>11) / (1 << 53)
}

// IntN returns a number in [0, n), or 0 when n is not positive.
func (d *draw) IntN(n int) int {
	return int(d.Float64() * float64(max(n, 0)))
}
