package system_test

import (
	"testing"

	"github.com/ilunesec/ilune/internal/system"
	"github.com/ilunesec/ilune/sdk"
)

func TestSame(t *testing.T) {
	meta := sdk.Metadata{Config: []sdk.ConfigField{
		{Name: "tenant_id"},
		{Name: "cloud", Default: "public"},
		{Name: "subscriptions", List: true},
	}}
	tests := []struct {
		name          string
		stored, file  map[string]string
		want          bool
		wantName, has string
	}{
		{
			"equal",
			map[string]string{"tenant_id": "a"},
			map[string]string{"tenant_id": "a"},
			true, "", "",
		},
		{
			"other tenant",
			map[string]string{"tenant_id": "a"},
			map[string]string{"tenant_id": "b"},
			false, "tenant_id", "",
		},
		{
			"default filled in",
			map[string]string{"tenant_id": "a", "cloud": ""},
			map[string]string{"tenant_id": "a", "cloud": "public"},
			true, "", "",
		},
		{
			"list in any order and case",
			map[string]string{"tenant_id": "a", "subscriptions": "s1,S2"},
			map[string]string{"tenant_id": "a", "subscriptions": " s2, s1"},
			true, "", "",
		},
		{
			"list differs",
			map[string]string{"tenant_id": "a", "subscriptions": "s1,s2"},
			map[string]string{"tenant_id": "a", "subscriptions": "s1,s3"},
			false, "subscriptions", "the file lacks s2; the file adds s3",
		},
		{
			"restricted file is another system",
			map[string]string{"tenant_id": "a"},
			map[string]string{"tenant_id": "a", "subscriptions": "s1"},
			false, "subscriptions", "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name, detail, same := system.Same(meta, tt.stored, tt.file)
			if same != tt.want || name != tt.wantName {
				t.Errorf("Same = %q, %q, %v; want %q, %v", name, detail, same, tt.wantName, tt.want)
			}
			if tt.has != "" && detail != ": "+tt.has {
				t.Errorf("detail = %q, want %q", detail, ": "+tt.has)
			}
		})
	}
}
