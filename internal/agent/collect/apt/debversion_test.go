package apt

import "testing"

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"1.0", "1.1", -1},
		{"1.10", "1.9", 1},
		{"1.0~rc1", "1.0", -1},
		{"1.0~rc1", "1.0~rc2", -1},
		{"1.0~~", "1.0~", -1},
		{"1.0", "1.0+b1", -1},
		{"1.0a", "1.0", 1},
		{"1.0a", "1.0+", -1}, // letters sort before non-letters
		{"1:1.0", "2.0", 1},  // epoch wins
		{"0:1.0", "1.0", 0},
		{"1.0-1", "1.0-2", -1},
		{"1.0-1ubuntu1", "1.0-1", 1},
		{"1.0-1ubuntu0.1", "1.0-1ubuntu1", -1},
		{"2.35-0ubuntu3.8", "2.35-0ubuntu3.10", -1},
		{"1.001", "1.1", 0}, // leading zeros
		{"3.0.2-0ubuntu1.18", "3.0.2-0ubuntu1.19", -1},
		{"7.81.0-1ubuntu1.20", "7.81.0-1ubuntu1.3", 1},
		{"1.2.3-1~22.04.1", "1.2.3-1", -1},
		{"5.15.0-125.135", "5.15.0-126.136", -1},
	}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := CompareVersions(c.b, c.a); got != -c.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d (reverse)", c.b, c.a, got, -c.want)
		}
	}
}
