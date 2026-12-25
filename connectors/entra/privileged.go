package entra

import (
	"slices"
	"strings"
)

// privilegedPermissions are the permissions that let an app take over or
// disrupt the tenant, listed by the app ID of the API. Microsoft does not mark
// privileged permissions, so this is Ilune's own list. It follows two Tenable
// indicators of exposure, "Dangerous application permissions affecting the
// tenant" and "Dangerous delegated permissions affecting the tenant".
var privilegedPermissions = map[string][]string{
	microsoftGraphAppID: {
		"AdministrativeUnit.ReadWrite.All",
		"Application.ReadWrite.All",
		"Application.ReadWrite.OwnedBy",
		"AppRoleAssignment.ReadWrite.All",
		"DeviceManagementConfiguration.ReadWrite.All",
		"DeviceManagementRBAC.ReadWrite.All",
		"Directory.ReadWrite.All",
		"Domain.ReadWrite.All",
		"EntitlementManagement.ReadWrite.All",
		"Group.ReadWrite.All",
		"GroupMember.ReadWrite.All",
		"Organization.ReadWrite.All",
		"Policy.ReadWrite.AuthenticationMethod",
		"Policy.ReadWrite.PermissionGrant",
		"PrivilegedAccess.ReadWrite.AzureADGroup",
		"PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup",
		"PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup",
		"RoleAssignmentSchedule.ReadWrite.Directory",
		"RoleEligibilitySchedule.ReadWrite.Directory",
		"RoleManagement.ReadWrite.Directory",
		"RoleManagementPolicy.ReadWrite.AzureADGroup",
		"RoleManagementPolicy.ReadWrite.Directory",
		"User.DeleteRestore.All",
		"User.EnableDisableAccount.All",
		"User.ReadWrite.All",
		"User-PasswordProfile.ReadWrite.All",
		"UserAuthenticationMethod.ReadWrite.All",
	},
	adSynchronizationAppID: {
		"ADSynchronization.ReadWrite.All",
	},
}

// privileged reports whether any of the permissions is on the list for that
// API. It ignores case, because a delegated grant can spell a permission in any
// case.
func privileged(resourceAppID string, permissions ...string) bool {
	listed := privilegedPermissions[resourceAppID]
	for _, permission := range permissions {
		if slices.ContainsFunc(listed, func(name string) bool {
			return strings.EqualFold(name, permission)
		}) {
			return true
		}
	}
	return false
}
