package status

import "testing"

func TestDiffVersions(t *testing.T) {
	for _, tc := range []struct{ shown, other, kind, same, diff string }{
		{"18.5", "18.3", "minor", "18.", "5"},
		{"2026.11.3", "2026.10.2", "minor", "2026.", "11.3"},
		{"v5.3.0", "v5.2.3", "minor", "v5.", "3.0"},
		{"2.6.3", "2.6.1", "patch", "2.6.", "3"},
		{"18.3", "17.4", "major", "", "18.3"},
		{"1.0.0", "1.0.0", "", "1.0.0", ""},
		{"1.0", "", "", "1.0", ""},
		{"2023-01-11", "2026-01-09", "major", "", "2023-01-11"},
	} {
		got := DiffVersions(tc.shown, tc.other)
		if got.Kind != tc.kind || got.Same != tc.same || got.Diff != tc.diff {
			t.Errorf("%s vs %s = %+v", tc.shown, tc.other, got)
		}
	}
}
