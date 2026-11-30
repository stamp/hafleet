package status

import "strings"

// VersionChange describes how far one version is from another, split so
// the portal can mark only the parts that differ.
type VersionChange struct {
	Kind string // "", "major", "minor", "patch" ("" = same version)
	Same string // leading part both share, including the trailing dot
	Diff string // the rest of the version being shown
}

// DiffVersions compares shown against other (both like 18.3, 2026.11.3,
// v5.2.3) and returns shown split at the first differing dot-separated
// part. The kind is by the index of that part: major, minor, then patch.
func DiffVersions(shown, other string) VersionChange {
	if shown == other || shown == "" || other == "" {
		return VersionChange{Same: shown}
	}
	prefix := ""
	if strings.HasPrefix(shown, "v") {
		prefix = "v"
	}
	a := strings.Split(strings.TrimPrefix(shown, "v"), ".")
	b := strings.Split(strings.TrimPrefix(other, "v"), ".")
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	if i == len(a) && i == len(b) {
		return VersionChange{Same: shown}
	}
	kind := "patch"
	switch i {
	case 0:
		kind = "major"
	case 1:
		kind = "minor"
	}
	same := ""
	if i > 0 {
		same = strings.Join(a[:i], ".") + "."
	}
	return VersionChange{Kind: kind, Same: prefix + same, Diff: strings.Join(a[i:], ".")}
}
