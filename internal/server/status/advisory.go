package status

import (
	"strings"
)

// Advisory is a published security advisory for a Home Assistant component
// (GitHub Security Advisories of home-assistant/core and /supervisor).
type Advisory struct {
	ID       string   `json:"id"`  // GHSA-xxxx
	CVE      string   `json:"cve"` // may be empty
	Summary  string   `json:"summary"`
	Severity string   `json:"severity"` // critical, high, medium/moderate, low
	URL      string   `json:"url"`
	Ranges   []string `json:"ranges"`  // e.g. ">= 2024.1.0, < 2024.1.6"
	Patched  []string `json:"patched"` // e.g. "2024.1.6"
}

// Affects reports whether version falls in any of the advisory's ranges.
func (a Advisory) Affects(version string) bool {
	if version == "" {
		return false
	}
	for _, r := range a.Ranges {
		if InRange(version, r) {
			return true
		}
	}
	return false
}

// InRange evaluates a GitHub advisory range such as ">= 1.0, < 1.4" or
// "<= 2024.2.1" against version, comparing dotted numbers.
func InRange(version, rng string) bool {
	rng = strings.TrimSpace(rng)
	if rng == "" {
		return false
	}
	for _, part := range strings.Split(rng, ",") {
		part = strings.TrimSpace(part)
		var op string
		for _, o := range []string{">=", "<=", "!=", "==", ">", "<", "="} {
			if strings.HasPrefix(part, o) {
				op = o
				break
			}
		}
		v := strings.TrimSpace(strings.TrimPrefix(part, op))
		if op == "" {
			op = "="
		}
		c := CompareDotted(version, v)
		ok := false
		switch op {
		case ">=":
			ok = c >= 0
		case "<=":
			ok = c <= 0
		case ">":
			ok = c > 0
		case "<":
			ok = c < 0
		case "=", "==":
			ok = c == 0
		case "!=":
			ok = c != 0
		}
		if !ok {
			return false
		}
	}
	return true
}

// severityLevel maps an advisory or vulnerability severity to a check level.
func severityLevel(sev string) Level {
	switch strings.ToLower(sev) {
	case "critical", "high":
		return Crit
	case "medium", "moderate":
		return Warn
	case "low":
		return Info
	}
	return Warn
}
