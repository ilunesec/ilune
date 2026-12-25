// Package system checks whether a scan file comes from the same system as a
// source. ilune-server uses it for uploads, and ilune upload uses it to find a
// file's source.
package system

import (
	"maps"
	"slices"
	"strings"

	"github.com/ilunesec/ilune/sdk"
)

// Same compares a source's settings with the settings in a scan file, and
// returns the first one that differs. A missing setting counts as empty, and an
// empty one as its default, if it has one. So a file that was limited to some
// subscriptions does not match a source for all of them.
func Same(
	meta sdk.Metadata, config, file map[string]string,
) (name, detail string, same bool) {
	names := slices.Collect(maps.Keys(config))
	for key := range file {
		if _, ok := config[key]; !ok {
			names = append(names, key)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		want, got := withDefault(meta, name, config[name]), withDefault(meta, name, file[name])
		if same, detail := sameSetting(meta, name, want, got); !same {
			return name, detail, false
		}
	}
	return "", "", true
}

// List settings match if they have the same items, ignoring order and case. If
// they differ, detail lists the items that only one side has.
func sameSetting(meta sdk.Metadata, name, want, got string) (same bool, detail string) {
	if want == got {
		return true, ""
	}
	if !isListSetting(meta, name) {
		return false, ""
	}
	missing, extra := setDifference(listItems(want), listItems(got))
	var parts []string
	if len(missing) > 0 {
		parts = append(parts, "the file lacks "+strings.Join(missing, ", "))
	}
	if len(extra) > 0 {
		parts = append(parts, "the file adds "+strings.Join(extra, ", "))
	}
	if len(parts) == 0 {
		return true, ""
	}
	return false, ": " + strings.Join(parts, "; ")
}

func withDefault(meta sdk.Metadata, name, value string) string {
	if value != "" {
		return value
	}
	for _, field := range meta.Config {
		if field.Name == name {
			return field.Default
		}
	}
	return ""
}

func isListSetting(meta sdk.Metadata, name string) bool {
	return slices.ContainsFunc(meta.Config, func(field sdk.ConfigField) bool {
		return field.Name == name && field.List
	})
}

// listItems splits a list setting into lowercase items, without blanks or
// duplicates.
func listItems(value string) map[string]bool {
	items := map[string]bool{}
	for _, item := range strings.Split(value, ",") {
		if item = strings.ToLower(strings.TrimSpace(item)); item != "" {
			items[item] = true
		}
	}
	return items
}

// setDifference returns the items only in want and only in got, sorted.
func setDifference(want, got map[string]bool) (missing, extra []string) {
	for item := range want {
		if !got[item] {
			missing = append(missing, item)
		}
	}
	for item := range got {
		if !want[item] {
			extra = append(extra, item)
		}
	}
	slices.Sort(missing)
	slices.Sort(extra)
	return missing, extra
}
