package server

import (
	"github.com/ilunesec/ilune/internal/apiserver"
	"github.com/ilunesec/ilune/internal/scanconfig"
)

func azureProblems(integration string, config map[string]string) []apiserver.FieldError {
	return append(tenantProblem(integration, config), subscriptionsProblem(integration, config)...)
}

// A source that the scanner cannot use is refused when it is created. A missing
// tenant_id is reported elsewhere.
func tenantProblem(integration string, config map[string]string) []apiserver.FieldError {
	tenant := config["tenant_id"]
	if tenant == "" {
		return nil
	}
	return settingProblem("tenant_id", scanconfig.CheckTenantID(integration, tenant))
}

// The same for subscriptions.
func subscriptionsProblem(integration string, config map[string]string) []apiserver.FieldError {
	err := scanconfig.CheckSubscriptions(integration, config["subscriptions"])
	return settingProblem("subscriptions", err)
}

func settingProblem(setting string, err error) []apiserver.FieldError {
	if err != nil {
		return []apiserver.FieldError{{Field: setting, Detail: err.Error()}}
	}
	return nil
}
