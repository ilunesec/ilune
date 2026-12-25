package server

import "github.com/ilunesec/ilune/internal/scanconfig"

func azureProblems(integration string, config map[string]string) []string {
	return append(tenantProblem(integration, config), subscriptionsProblem(integration, config)...)
}

// A source that the scanner cannot use is refused when it is created. A missing
// tenant_id is reported elsewhere.
func tenantProblem(integration string, config map[string]string) []string {
	tenant := config["tenant_id"]
	if tenant == "" {
		return nil
	}
	if err := scanconfig.CheckTenantID(integration, tenant); err != nil {
		return []string{err.Error()}
	}
	return nil
}

// The same for subscriptions.
func subscriptionsProblem(integration string, config map[string]string) []string {
	if err := scanconfig.CheckSubscriptions(integration, config["subscriptions"]); err != nil {
		return []string{err.Error()}
	}
	return nil
}
