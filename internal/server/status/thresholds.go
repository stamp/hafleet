package status

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Duration is a time.Duration that reads and writes JSON as "26h", "7d"
// or "45m".
type Duration time.Duration

func (d Duration) MarshalJSON() ([]byte, error) {
	td := time.Duration(d)
	if td%(24*time.Hour) == 0 && td != 0 {
		return json.Marshal(strconv.FormatInt(int64(td/(24*time.Hour)), 10) + "d")
	}
	return json.Marshal(td.String())
}

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string like \"26h\" or \"7d\": %w", err)
	}
	v, err := ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// ParseDuration accepts Go durations plus a "d" (day) suffix.
func ParseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.ParseFloat(days, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(n * float64(24*time.Hour)), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	return d, nil
}

// Thresholds are the limits the checks use. Tags can override any of
// them; unset fields keep the defaults.
type Thresholds struct {
	OfflineWarn     Duration `json:"offline_warn"`
	OfflineCrit     Duration `json:"offline_crit"`
	HABackupMaxAge  Duration `json:"ha_backup_max_age"`
	BackupMaxAge    Duration `json:"backup_max_age"`
	OffsiteMaxAge   Duration `json:"offsite_max_age"`
	RebootWarnAfter Duration `json:"reboot_warn_after"`
	ListsMaxAge     Duration `json:"apt_lists_max_age"`
	EOLWarnBefore   Duration `json:"eol_warn_before"`
	DiskWarnPct     float64  `json:"disk_warn_pct"` // agents that only report a percentage
	DiskCritPct     float64  `json:"disk_crit_pct"`
	// DiskWarnGB and DiskCritGB apply when the agent reports free bytes.
	// DiskGaugeGB is where the portal's disk gauge starts to fill.
	DiskWarnGB       float64 `json:"disk_warn_gb"`
	DiskCritGB       float64 `json:"disk_crit_gb"`
	DiskGaugeGB      float64 `json:"disk_gauge_gb"`
	HABehindReleases int     `json:"ha_behind_releases"`
	// SecurityNotifyAfter delays notifications about pending security
	// updates, which unattended-upgrades usually installs within a day.
	SecurityNotifyAfter Duration `json:"security_notify_after"`
	// AlertDelay is how long a problem must last before it becomes an
	// alert. Shorter blips (disk filling during a backup, Home Assistant
	// restarting, a backup retried) never show up as alerts.
	AlertDelay Duration `json:"alert_delay"`
}

// Defaults are used when no tag sets anything.
var Defaults = Thresholds{
	AlertDelay:          Duration(time.Hour),
	OfflineWarn:         Duration(45 * time.Minute),
	OfflineCrit:         Duration(2 * time.Hour),
	HABackupMaxAge:      Duration(26 * time.Hour),
	BackupMaxAge:        Duration(48 * time.Hour),
	OffsiteMaxAge:       Duration(7 * 24 * time.Hour),
	RebootWarnAfter:     Duration(7 * 24 * time.Hour),
	ListsMaxAge:         Duration(3 * 24 * time.Hour),
	EOLWarnBefore:       Duration(90 * 24 * time.Hour),
	DiskWarnPct:         15,
	DiskCritPct:         5,
	DiskWarnGB:          8,
	DiskCritGB:          2,
	DiskGaugeGB:         16,
	HABehindReleases:    2,
	SecurityNotifyAfter: Duration(7 * 24 * time.Hour),
}

// Merge applies a tag's JSON overrides on top of the defaults.
func Merge(overrides []byte) (Thresholds, error) {
	return MergeAll(overrides)
}

// MergeAll applies several tags' overrides on top of the defaults, in
// order: a later one wins where two set the same field. A broken one is
// skipped and reported.
func MergeAll(overrides ...[]byte) (Thresholds, error) {
	t := Defaults
	var firstErr error
	for _, o := range overrides {
		if len(o) == 0 {
			continue
		}
		next := t
		dec := json.NewDecoder(strings.NewReader(string(o)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&next); err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("thresholds: %w", err)
			}
			continue
		}
		t = next
	}
	return t, firstErr
}

func (d Duration) D() time.Duration { return time.Duration(d) }

// Releases are the latest stable Home Assistant versions.
type Releases struct {
	Core       string `json:"core"`
	Supervisor string `json:"supervisor"`
	OS         string `json:"os"`
	// OSBoards maps each official Home Assistant OS board to its latest
	// version. A board missing here is an unofficial build.
	OSBoards map[string]string `json:"os_boards,omitempty"`
	// ForkOS maps the GitHub repository of an unofficial Home Assistant
	// OS build (see OSForkRepo) to its latest release.
	ForkOS map[string]string `json:"fork_os,omitempty"`
}

// Context is server-side knowledge used when evaluating a report.
type Context struct {
	Thresholds *Thresholds // nil means Defaults
	Releases   Releases
	// RemoteDigests maps an image reference to the digest its tag points
	// to in the registry.
	RemoteDigests map[string]string
	// Advisories per Home Assistant component: "core", "supervisor".
	Advisories map[string][]Advisory
	// Vulns are the host's open vulnerability findings (Dependency-Track).
	Vulns []Vuln
}

// Vuln is one vulnerability finding in a component that runs on the host.
type Vuln struct {
	ID        string  `json:"id"`     // CVE-…, GHSA-…
	Source    string  `json:"source"` // NVD, GITHUB, OSV …
	Severity  string  `json:"severity"`
	CVSS      float64 `json:"cvss"`
	Component string  `json:"component"`
	Version   string  `json:"version"`
	Where     string  `json:"where"` // "host" or the image reference
	URL       string  `json:"url,omitempty"`
}

func (c Context) th() Thresholds {
	if c.Thresholds == nil {
		return Defaults
	}
	return *c.Thresholds
}

// MonthsBehind returns how many monthly Home Assistant releases installed
// (YYYY.M.x) is behind latest, or -1 if either cannot be parsed.
func MonthsBehind(installed, latest string) int {
	parse := func(v string) (int, bool) {
		parts := strings.SplitN(v, ".", 3)
		if len(parts) < 2 {
			return 0, false
		}
		y, err1 := strconv.Atoi(parts[0])
		m, err2 := strconv.Atoi(parts[1])
		if err1 != nil || err2 != nil || y < 2000 || m < 1 || m > 12 {
			return 0, false
		}
		return y*12 + m, true
	}
	a, ok1 := parse(installed)
	b, ok2 := parse(latest)
	if !ok1 || !ok2 {
		return -1
	}
	if b < a {
		return 0
	}
	return b - a
}

// CompareDotted compares versions like 2026.11.2 numerically per part.
// Non-numeric suffixes (2026.12.0b1) sort before the plain version.
func CompareDotted(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y string
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		xn, xs := splitNum(x)
		yn, ys := splitNum(y)
		if xn != yn {
			if xn < yn {
				return -1
			}
			return 1
		}
		if xs != ys {
			switch {
			case xs == "":
				return 1
			case ys == "":
				return -1
			case xs < ys:
				return -1
			default:
				return 1
			}
		}
	}
	return 0
}

func splitNum(s string) (int, string) {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	n, _ := strconv.Atoi(s[:i])
	return n, s[i:]
}
