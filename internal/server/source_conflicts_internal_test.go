package server

import (
	"testing"

	"github.com/ilunesec/ilune/sdk"
)

// A taken system is shown on a setting the integration has, or else on the name.
func TestSystemField(t *testing.T) {
	optional := sdk.ConfigField{Name: "api_url"}
	required := sdk.ConfigField{Name: "account_id", Required: true}
	tests := []struct {
		settings []sdk.ConfigField
		want     string
	}{
		{[]sdk.ConfigField{optional, required}, "account_id"},
		{[]sdk.ConfigField{optional}, "api_url"},
		{nil, "name"},
	}
	for _, tt := range tests {
		if got := systemField(sdk.Metadata{Config: tt.settings}); got != tt.want {
			t.Errorf("systemField(%v) = %q, want %q", tt.settings, got, tt.want)
		}
	}
}
