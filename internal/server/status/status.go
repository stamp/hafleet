// Package status turns a host's latest report into traffic-light checks
// for the portal. Alerting on these checks comes in a later milestone.
package status

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/stamp/hafleet/internal/report"
)

// Level is the severity of a check.
type Level int

const (
	OK Level = iota
	Info
	Warn
	Crit
)

func (l Level) String() string {
	switch l {
	case Info:
		return "info"
	case Warn:
		return "warn"
	case Crit:
		return "crit"
	}
	return "ok"
}

// Area groups checks into the overview columns.
type Area string

const (
	AreaOnline  Area = "online"
	AreaUpdates Area = "updates"
	AreaBackup  Area = "backup"
	AreaHealth  Area = "health"
)

// Check is one evaluated condition.
type Check struct {
	Area   Area
	Key    string
	Level  Level
	Title  string
	Detail string
	// Silenced is set by the server when the check's alert is acknowledged
	// or snoozed. The level stays (alerts keep tracking it), but the
	// check no longer colours the host.
	Silenced bool
}

// Host is the evaluated status of one host.
type Host struct {
	Checks []Check
	// Summaries for the overview columns.
	Updates string
	Backup  string
}

// Worst returns the highest level among checks in area ("" = all) that
// are not silenced.
func (h Host) Worst(area Area) Level {
	worst := OK
	for _, c := range h.Checks {
		if (area == "" || c.Area == area) && !c.Silenced && c.Level > worst {
			worst = c.Level
		}
	}
	return worst
}

// Top returns the title of the worst problem in area, or "".
func (h Host) Top(area Area) string {
	var best *Check
	for i, c := range h.Checks {
		if c.Area == area && !c.Silenced && c.Level > OK && (best == nil || c.Level > best.Level) {
			best = &h.Checks[i]
		}
	}
	if best == nil {
		return ""
	}
	return best.Title
}

// Problems returns checks above OK that are not silenced, worst first.
func (h Host) Problems() []Check { return h.problems(false) }

// SilencedProblems returns the acknowledged or snoozed checks, worst first.
func (h Host) SilencedProblems() []Check { return h.problems(true) }

func (h Host) problems(silenced bool) []Check {
	var out []Check
	for _, c := range h.Checks {
		if c.Level > OK && c.Silenced == silenced {
			out = append(out, c)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Level > out[j].Level })
	return out
}

// Silence marks the checks with the given keys as silenced.
func (h *Host) Silence(keys map[string]bool) {
	for i := range h.Checks {
		if keys[h.Checks[i].Key] {
			h.Checks[i].Silenced = true
		}
	}
}

func (h *Host) add(area Area, key string, level Level, title, detail string) {
	h.Checks = append(h.Checks, Check{Area: area, Key: key, Level: level, Title: title, Detail: detail})
}

// shortList joins up to n items and says how many were left out.
func shortList(items []string, n int) string {
	if len(items) <= n {
		return strings.Join(items, ", ")
	}
	return strings.Join(items[:n], ", ") + " and " + strconv.Itoa(len(items)-n) + " more"
}

// Age formats a duration for humans: "5m", "3h", "4d".
func Age(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "now"
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}

// Evaluate checks a report with the default thresholds and no server-side
// context.
func Evaluate(r *report.Report, lastSeen, now time.Time) Host {
	return EvaluateWith(r, lastSeen, now, Context{})
}

// EvaluateWith checks a report received at lastSeen. r may be nil when the
// host has enrolled but not reported yet.
func EvaluateWith(r *report.Report, lastSeen, now time.Time, ctx Context) Host {
	th := ctx.th()
	var h Host
	if r == nil || lastSeen.IsZero() {
		h.add(AreaOnline, "no-report", Warn, "No report yet", "The agent has enrolled but not sent a report.")
		return h
	}

	switch age := now.Sub(lastSeen); {
	case age > th.OfflineCrit.D():
		h.add(AreaOnline, "offline", Crit, "Agent silent", "Last report "+Age(age)+" ago.")
	case age > th.OfflineWarn.D():
		h.add(AreaOnline, "offline", Warn, "Agent late", "Last report "+Age(age)+" ago.")
	default:
		h.add(AreaOnline, "offline", OK, "Online", "Last report "+Age(age)+" ago.")
	}

	evalUpdates(&h, r, now, th, ctx)
	evalSecurity(&h, r, ctx)
	evalBackups(&h, r, now, th)
	evalHealth(&h, r, th)
	return h
}

// securityWaiting reports whether pending security updates are still
// waiting for unattended-upgrades to install them, with a note saying
// when it runs next. They stop waiting once a run started after they
// appeared and had an hour to finish, or when a run should have happened
// but none did.
func securityWaiting(c report.Component, p *report.UpdatePolicy, now time.Time) (string, bool) {
	if p == nil || !p.Installed || !p.UnattendedUpgrades || !p.TimersEnabled || p.LastResult == "error" {
		return "", false
	}
	since, err := time.Parse(time.RFC3339, c.Extra["security_since"])
	if err != nil {
		return "", false // agents before 1.1 do not say when they appeared
	}
	for _, run := range []*time.Time{p.LastRun, p.LastTriggered} {
		if run != nil && run.After(since) && now.Sub(*run) > time.Hour {
			return "", false
		}
	}
	delay := time.Duration(p.RandomDelaySeconds) * time.Second
	// The apt timers run daily; give up waiting when a day has passed
	// without a run (timer not firing, host asleep at the scheduled time).
	if now.After(since.Add(24*time.Hour + delay + time.Hour)) {
		return "", false
	}
	note := "Waiting for unattended-upgrades"
	if p.NextRun != nil {
		note += " (next run " + p.NextRun.UTC().Format("Mon 2 Jan 15:04")
		if delay > 0 {
			note += " + up to " + Age(delay)
		}
		note += ")"
	}
	return note + ":", true
}

func evalUpdates(h *Host, r *report.Report, now time.Time, th Thresholds, ctx Context) {
	var pending, security, haUpdates int
	var imageUpdates []string
	known := false // whether the report says anything about updates
	var haNames []string
	runningNoBoot := []string{}
	for _, c := range r.Components {
		switch c.Type {
		case report.ComponentOSPackageSet:
			known = true
			pending += c.Pending
			security += c.PendingSecurity
			if lu, err := time.Parse(time.RFC3339, c.Extra["lists_updated"]); err == nil && now.Sub(lu) > th.ListsMaxAge.D() {
				h.add(AreaUpdates, "apt-lists-old", Warn, "Package lists are old",
					"apt lists were last updated "+Age(now.Sub(lu))+" ago, so the update counts may be wrong.")
			}
			if len(c.Details) > 0 {
				level, detail := Warn, shortList(c.Details, 10)
				if note, waiting := securityWaiting(c, r.UpdatePolicy, now); waiting {
					level, detail = Info, note+" "+detail
				}
				h.add(AreaUpdates, "security-updates", level, strconv.Itoa(c.PendingSecurity)+" security updates pending", detail)
			}
		case report.ComponentHACore, report.ComponentHASupervisor, report.ComponentOS, report.ComponentHAApp, report.ComponentHAUpdateEntity:
			if c.Type == report.ComponentHACore && c.Latest == "" && ctx.Releases.Core != "" && c.Installed != "" {
				// HA Container reports no latest version; use the release feed.
				c.Latest = ctx.Releases.Core
				c.UpdateAvailable = CompareDotted(c.Installed, c.Latest) < 0
			}
			if c.Type == report.ComponentHACore && th.HABehindReleases > 0 {
				if n := MonthsBehind(c.Installed, c.Latest); n > th.HABehindReleases {
					h.add(AreaUpdates, "ha-core-behind", Warn, "Home Assistant is "+strconv.Itoa(n)+" releases behind",
						"Installed "+c.Installed+", latest "+c.Latest+". Old versions miss security fixes and are harder to upgrade.")
				}
			}
			if c.Latest != "" {
				known = true
			}
			if c.UpdateAvailable {
				haUpdates++
				label := c.Name
				if t := c.Extra["title"]; t != "" {
					label = t
				}
				haNames = append(haNames, label+" "+c.Installed+" → "+c.Latest)
			}
		case report.ComponentContainer:
			if remote, ok := ctx.RemoteDigests[c.Image]; ok && c.Digest != "" && remote != "" && remote != c.Digest && c.Extra["state"] == "running" {
				imageUpdates = append(imageUpdates, c.Name)
			}
			if c.Extra["state"] == "running" && c.Extra["starts_on_boot"] == "false" {
				runningNoBoot = append(runningNoBoot, c.Name)
			}
		}
	}
	if haUpdates > 0 {
		h.add(AreaUpdates, "ha-updates", Info, strconv.Itoa(haUpdates)+" Home Assistant updates available", strings.Join(haNames, "; "))
	}
	if len(imageUpdates) > 0 {
		h.add(AreaUpdates, "image-updates", Info, strconv.Itoa(len(imageUpdates))+" containers have a newer image",
			"The image tag points to a newer digest in the registry: "+strings.Join(imageUpdates, ", "))
	}
	if pending > security {
		h.add(AreaUpdates, "updates", Info, strconv.Itoa(pending)+" package updates pending", "")
	}

	var parts []string
	if security > 0 {
		parts = append(parts, strconv.Itoa(security)+" security")
	}
	if pending > 0 {
		parts = append(parts, strconv.Itoa(pending)+" packages")
	}
	if haUpdates > 0 {
		parts = append(parts, strconv.Itoa(haUpdates)+" HA")
	}
	switch {
	case len(parts) > 0:
		h.Updates = strings.Join(parts, ", ")
	case known:
		h.Updates = "up to date"
	default:
		h.Updates = "no data"
	}

	if p := r.UpdatePolicy; p != nil {
		switch {
		case !p.Installed:
			h.add(AreaUpdates, "auto-updates", Warn, "unattended-upgrades not installed", "Security updates are not installed automatically.")
		case !p.UnattendedUpgrades:
			h.add(AreaUpdates, "auto-updates", Warn, "Automatic updates are off", "APT::Periodic::Unattended-Upgrade or Update-Package-Lists is 0.")
		case !p.TimersEnabled:
			h.add(AreaUpdates, "auto-updates", Warn, "apt timers disabled", "apt-daily.timer or apt-daily-upgrade.timer is disabled or masked.")
		case p.LastResult == "error":
			h.add(AreaUpdates, "auto-updates", Warn, "Last unattended upgrade failed", "See /var/log/unattended-upgrades/unattended-upgrades.log.")
		}
		if p.AutoReboot && len(runningNoBoot) > 0 {
			h.add(AreaHealth, "reboot-restart", Warn, "Containers will not come back after an automatic reboot",
				"No restart policy or systemd unit: "+strings.Join(runningNoBoot, ", "))
		}
	}

	if rr := r.RebootRequired; rr != nil && rr.Required {
		autoReboot := r.UpdatePolicy != nil && r.UpdatePolicy.AutoReboot
		level, detail := Info, ""
		if rr.Since != nil {
			detail = "Since " + Age(now.Sub(*rr.Since)) + " ago."
			if now.Sub(*rr.Since) > th.RebootWarnAfter.D() && !autoReboot {
				level = Warn
			}
		}
		if autoReboot {
			detail += " Automatic reboot is on (" + r.UpdatePolicy.AutoRebootTime + ")."
		}
		if len(rr.Packages) > 0 {
			detail += " Packages: " + strings.Join(rr.Packages, ", ")
		}
		h.add(AreaUpdates, "reboot-required", level, "Reboot required", strings.TrimSpace(detail))
	}

	if end, ok := EOL(r.Host.OSID, r.Host.OSVersion); ok {
		switch left := end.Sub(now); {
		case left < 0:
			h.add(AreaUpdates, "os-eol", Crit, r.Host.OS+" is end of life", "Support ended "+end.Format("2006-01-02")+".")
		case left < th.EOLWarnBefore.D():
			h.add(AreaUpdates, "os-eol", Warn, r.Host.OS+" reaches end of life soon", "Support ends "+end.Format("2006-01-02")+".")
		}
	}
}

var weekdays = map[string]int{"mon": 0, "tue": 1, "wed": 2, "thu": 3, "fri": 4, "sat": 5, "sun": 6}

// ScheduleInterval returns the longest time between two runs of a Home
// Assistant backup schedule, or 0 when there is no usable schedule.
func ScheduleInterval(s *report.BackupSchedule) time.Duration {
	if s == nil {
		return 0
	}
	switch s.Recurrence {
	case "daily":
		return 24 * time.Hour
	case "custom_days":
		var days []int
		for _, d := range s.Days {
			if i, ok := weekdays[strings.ToLower(d)]; ok && !slices.Contains(days, i) {
				days = append(days, i)
			}
		}
		if len(days) == 0 {
			return 0
		}
		slices.Sort(days)
		gap := 7 - days[len(days)-1] + days[0] // wrap around the week
		for i := 1; i < len(days); i++ {
			gap = max(gap, days[i]-days[i-1])
		}
		return time.Duration(gap) * 24 * time.Hour
	}
	return 0
}

func evalBackups(h *Host, r *report.Report, now time.Time, th Thresholds) {
	if len(r.Backups) == 0 {
		h.add(AreaBackup, "no-backup", Warn, "No backup reported", "Neither Home Assistant backups nor backup status files were found.")
		h.Backup = "none"
		return
	}
	var newest, newestOffsite time.Time
	offsiteMax := th.OffsiteMaxAge.D()
	for _, b := range r.Backups {
		label := b.Type
		if b.Name != "" {
			label = b.Name
		}
		if b.LastAttemptOK != nil && !*b.LastAttemptOK {
			h.add(AreaBackup, "backup-failed:"+label, Warn, "Backup "+label+" failed", "The last attempt did not succeed.")
		}
		if b.LastSuccess == nil {
			h.add(AreaBackup, "backup-missing:"+label, Warn, "Backup "+label+" has never succeeded", "")
			continue
		}
		age := now.Sub(*b.LastSuccess)
		maxAge := th.BackupMaxAge.D()
		detail := ""
		if b.Type == "ha-backup" {
			maxAge = th.HABackupMaxAge.D()
			// Follow Home Assistant's schedule: a weekly backup is fine at
			// six days old. The grace on top is what HABackupMaxAge allows
			// beyond a day.
			if every := ScheduleInterval(b.Schedule); every > 0 {
				grace := max(th.HABackupMaxAge.D()-24*time.Hour, 2*time.Hour)
				maxAge = max(maxAge, every+grace)
				detail = "Home Assistant's schedule runs every " + Age(every) + "."
				if b.NextAttempt != nil {
					detail += " Next run " + b.NextAttempt.UTC().Format("2006-01-02 15:04") + " UTC."
				}
			}
			if b.Offsite {
				offsiteMax = max(offsiteMax, maxAge)
			}
		}
		if age > maxAge {
			h.add(AreaBackup, "backup-old:"+label, Crit, "Backup "+label+" is "+Age(age)+" old", detail)
		}
		if b.LastSuccess.After(newest) {
			newest = *b.LastSuccess
		}
		if b.Offsite && b.LastSuccess.After(newestOffsite) {
			newestOffsite = *b.LastSuccess
		}
	}
	if newestOffsite.IsZero() || now.Sub(newestOffsite) > offsiteMax {
		h.add(AreaBackup, "no-offsite", Warn, "No recent offsite backup", "No backup stored away from the host in the last "+Age(offsiteMax)+".")
	}
	if newest.IsZero() {
		h.Backup = "never"
	} else {
		h.Backup = Age(now.Sub(newest)) + " ago"
	}
}

// GB is a gigabyte (10^9 bytes, as disks are sold).
const GB = 1e9

func evalHealth(h *Host, r *report.Report, th Thresholds) {
	if r.Health.DiskTotalBytes > 0 {
		free := float64(r.Health.DiskFreeBytes) / GB
		detail := fmt.Sprintf("%.1f GB of %.1f GB free.", free, float64(r.Health.DiskTotalBytes)/GB)
		switch {
		case free < th.DiskCritGB:
			h.add(AreaHealth, "disk", Crit, fmt.Sprintf("Disk almost full (%.1f GB free)", free), detail)
		case free < th.DiskWarnGB:
			h.add(AreaHealth, "disk", Warn, fmt.Sprintf("Low disk space (%.1f GB free)", free), detail)
		}
	} else if d := r.Health.DiskFreePct; d != nil {
		switch {
		case *d < th.DiskCritPct:
			h.add(AreaHealth, "disk", Crit, fmt.Sprintf("Disk almost full (%.0f%% free)", *d), "")
		case *d < th.DiskWarnPct:
			h.add(AreaHealth, "disk", Warn, fmt.Sprintf("Low disk space (%.0f%% free)", *d), "")
		}
	}
	haBackup := false
	for _, b := range r.Backups {
		haBackup = haBackup || (b.Type == "ha-backup" && b.LastSuccess != nil)
	}
	for _, issue := range r.Health.Issues {
		// The Supervisor only sees backups in its own storage, so it
		// raises this for backups kept only by a cloud backup agent. The
		// backup checks above already judge Home Assistant's backups.
		if haBackup && strings.HasPrefix(issue, "issue: no_current_backup/") {
			continue
		}
		level := Warn
		if strings.HasSuffix(issue, "[critical]") || strings.HasSuffix(issue, "[error]") {
			level = Crit
		}
		h.add(AreaHealth, "issue:"+issue, level, "Home Assistant: "+issue, "")
	}
	for _, e := range r.Errors {
		h.add(AreaHealth, "collector:"+e.Collector, Warn, "Collector "+e.Collector+" failed", e.Message)
	}
}

func evalSecurity(h *Host, r *report.Report, ctx Context) {
	for _, c := range r.Components {
		var kind string
		switch c.Type {
		case report.ComponentHACore:
			kind = "core"
		case report.ComponentHASupervisor:
			kind = "supervisor"
		default:
			continue
		}
		var hits []Advisory
		worst := OK
		for _, a := range ctx.Advisories[kind] {
			if a.Affects(c.Installed) {
				hits = append(hits, a)
				if l := severityLevel(a.Severity); l > worst {
					worst = l
				}
			}
		}
		if len(hits) == 0 {
			continue
		}
		name := map[string]string{"core": "Home Assistant", "supervisor": "Supervisor"}[kind]
		var lines []string
		for _, a := range hits {
			line := a.ID
			if a.CVE != "" {
				line += " (" + a.CVE + ")"
			}
			line += " " + strings.ToLower(a.Severity) + ": " + a.Summary
			if len(a.Patched) > 0 {
				line += ", fixed in " + strings.Join(a.Patched, ", ")
			}
			lines = append(lines, line)
		}
		title := fmt.Sprintf("%s %s has %d known security advisories", name, c.Installed, len(hits))
		if len(hits) == 1 {
			title = fmt.Sprintf("%s %s has a known security advisory", name, c.Installed)
		}
		h.add(AreaUpdates, "ha-advisory:"+kind, worst, title, strings.Join(lines, "; "))
	}

	// Dependency-Track findings, grouped by severity.
	var crit, high []Vuln
	for _, v := range ctx.Vulns {
		switch strings.ToLower(v.Severity) {
		case "critical":
			crit = append(crit, v)
		case "high":
			high = append(high, v)
		}
	}
	describe := func(vs []Vuln) string {
		sort.SliceStable(vs, func(i, j int) bool { return vs[i].CVSS > vs[j].CVSS })
		var parts []string
		for i, v := range vs {
			if i == 5 {
				parts = append(parts, fmt.Sprintf("and %d more", len(vs)-5))
				break
			}
			parts = append(parts, v.ID+" in "+v.Component+" "+v.Version+" ("+v.Where+")")
		}
		return strings.Join(parts, "; ")
	}
	if len(crit) > 0 {
		h.add(AreaUpdates, "vulns-critical", Crit, plural(len(crit), "critical vulnerability", "critical vulnerabilities"), describe(crit))
	}
	if len(high) > 0 {
		h.add(AreaUpdates, "vulns-high", Warn, plural(len(high), "high-severity vulnerability", "high-severity vulnerabilities"), describe(high))
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}
