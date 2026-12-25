package access

import "fmt"

// Role is what a person or their API token may do. Each role includes
// everything the lower roles can do.
type Role string

// The roles, from least to most.
const (
	// RoleNone is a signed-in person who has no role yet, shown as pending.
	RoleNone          Role = ""
	RoleViewer        Role = "viewer"
	RoleOperator      Role = "operator"
	RoleAdministrator Role = "administrator"
)

// rank orders the roles. An unknown role ranks the same as RoleNone, so it
// allows nothing.
func (r Role) rank() int {
	switch r {
	case RoleViewer:
		return 1
	case RoleOperator:
		return 2
	case RoleAdministrator:
		return 3
	case RoleNone:
		return 0
	}
	return 0
}

// AtLeast reports whether r can do everything that minimum can.
func (r Role) AtLeast(minimum Role) bool {
	return r.rank() >= minimum.rank()
}

// ParseRole reads a role name. The empty string is RoleNone.
func ParseRole(name string) (Role, error) {
	role := Role(name)
	if role != RoleNone && role.rank() == 0 {
		return RoleNone, fmt.Errorf("unknown role %q: want viewer, operator or administrator", name)
	}
	return role, nil
}
