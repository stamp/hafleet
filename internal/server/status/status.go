// Package status turns a host's latest report into traffic-light checks
// for the portal. Alerting on these checks comes in a later milestone.
package status

import (
	"fmt"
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
}

// Thresholds used by Evaluate.
const (
	offlineWarn     = 45 * time.Minute
	offlineCrit     = 2 * time.Hour
	haBackupMaxAge  = 26 * time.Hour
	backupMaxAge    = 48 * time.Hour
	offsiteMaxAge   = 7 * 24 * time.Hour
	rebootWarnAfter = 7 * 24 * time.Hour
	listsMaxAge     = 3 * 24 * time.Hour
	eolWarnBefore   = 90 * 24 * time.Hour
	diskWarnPct     = 15.0
	diskCritPct     = 5.0
)

// Host is the evaluated status of one host.
type Host struct {
	Checks []Check
	// Summaries for the overview columns.
	Updates string
	Backup  string
}

// Worst returns the highest level among checks in area ("" = all).
func (h Host) Worst(area Area) Level {
	worst := OK
	for _, c := range h.Checks {
		if (area == "" || c.Area == area) && c.Level > worst {
			worst = c.Level
		}
	}
	return worst
}

// Top returns the title of the worst problem in area, or "".
func (h Host) Top(area Area) string {
	var best *Check
	for i, c := range h.Checks {
		if c.Area == area && c.Level > OK && (best == nil || c.Level > best.Level) {
			best = &h.Checks[i]
		}
	}
	if best == nil {
		return ""
	}
	return best.Title
}

// Problems returns checks above OK, worst first.
func (h Host) Problems() []Check {
	var out []Check
	for _, c := range h.Checks {
		if c.Level > OK {
			out = append(out, c)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Level > out[j].Level })
	return out
}

func (h *Host) add(area Area, key string, level Level, title, detail string) {
	h.Checks = append(h.Checks, Check{Area: area, Key: key, Level: level, Title: title, Detail: detail})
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

// Evaluate checks a report received at lastSeen. r may be nil when the host
// has enrolled but not reported yet.
func Evaluate(r *report.Report, lastSeen, now time.Time) Host {
	var h Host
	if r == nil || lastSeen.IsZero() {
		h.add(AreaOnline, "no-report", Warn, "No report yet", "The agent has enrolled but not sent a report.")
		return h
	}

	switch age := now.Sub(lastSeen); {
	case age > offlineCrit:
		h.add(AreaOnline, "offline", Crit, "Agent silent", "Last report "+Age(age)+" ago.")
	case age > offlineWarn:
		h.add(AreaOnline, "offline", Warn, "Agent late", "Last report "+Age(age)+" ago.")
	default:
		h.add(AreaOnline, "offline", OK, "Online", "Last report "+Age(age)+" ago.")
	}

	evalUpdates(&h, r, now)
	evalBackups(&h, r, now)
	evalHealth(&h, r)
	return h
}

func evalUpdates(h *Host, r *report.Report, now time.Time) {
	var pending, security, haUpdates int
	known := false // whether the report says anything about updates
	var haNames []string
	runningNoBoot := []string{}
	for _, c := range r.Components {
		switch c.Type {
		case report.ComponentOSPackageSet:
			known = true
			pending += c.Pending
			security += c.PendingSecurity
			if lu, err := time.Parse(time.RFC3339, c.Extra["lists_updated"]); err == nil && now.Sub(lu) > listsMaxAge {
				h.add(AreaUpdates, "apt-lists-old", Warn, "Package lists are old",
					"apt lists were last updated "+Age(now.Sub(lu))+" ago, so the update counts may be wrong.")
			}
			if len(c.Details) > 0 {
				h.add(AreaUpdates, "security-updates", Warn, strconv.Itoa(c.PendingSecurity)+" security updates pending",
					strings.Join(c.Details, ", "))
			}
		case report.ComponentHACore, report.ComponentHASupervisor, report.ComponentOS, report.ComponentHAApp, report.ComponentHAUpdateEntity:
			if c.Latest != "" {
				known = true
			}
			if c.UpdateAvailable {
				haUpdates++
				haNames = append(haNames, c.Name+" "+c.Installed+" → "+c.Latest)
			}
		case report.ComponentContainer:
			if c.Extra["state"] == "running" && c.Extra["starts_on_boot"] == "false" {
				runningNoBoot = append(runningNoBoot, c.Name)
			}
		}
	}
	if haUpdates > 0 {
		h.add(AreaUpdates, "ha-updates", Info, strconv.Itoa(haUpdates)+" Home Assistant updates available", strings.Join(haNames, "; "))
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
			if now.Sub(*rr.Since) > rebootWarnAfter && !autoReboot {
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
		case left < eolWarnBefore:
			h.add(AreaUpdates, "os-eol", Warn, r.Host.OS+" reaches end of life soon", "Support ends "+end.Format("2006-01-02")+".")
		}
	}
}

func evalBackups(h *Host, r *report.Report, now time.Time) {
	if len(r.Backups) == 0 {
		h.add(AreaBackup, "no-backup", Warn, "No backup reported", "Neither Home Assistant backups nor backup status files were found.")
		h.Backup = "none"
		return
	}
	var newest, newestOffsite time.Time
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
		maxAge := backupMaxAge
		if b.Type == "ha-backup" {
			maxAge = haBackupMaxAge
		}
		if age > maxAge {
			h.add(AreaBackup, "backup-old:"+label, Crit, "Backup "+label+" is "+Age(age)+" old", "")
		}
		if b.LastSuccess.After(newest) {
			newest = *b.LastSuccess
		}
		if b.Offsite && b.LastSuccess.After(newestOffsite) {
			newestOffsite = *b.LastSuccess
		}
	}
	if newestOffsite.IsZero() || now.Sub(newestOffsite) > offsiteMaxAge {
		h.add(AreaBackup, "no-offsite", Warn, "No recent offsite backup", "No backup stored away from the host in the last 7 days.")
	}
	if newest.IsZero() {
		h.Backup = "never"
	} else {
		h.Backup = Age(now.Sub(newest)) + " ago"
	}
}

func evalHealth(h *Host, r *report.Report) {
	if d := r.Health.DiskFreePct; d != nil {
		switch {
		case *d < diskCritPct:
			h.add(AreaHealth, "disk", Crit, fmt.Sprintf("Disk almost full (%.0f%% free)", *d), "")
		case *d < diskWarnPct:
			h.add(AreaHealth, "disk", Warn, fmt.Sprintf("Low disk space (%.0f%% free)", *d), "")
		}
	}
	for _, issue := range r.Health.Issues {
		h.add(AreaHealth, "issue:"+issue, Warn, "Supervisor: "+issue, "")
	}
	for _, e := range r.Errors {
		h.add(AreaHealth, "collector:"+e.Collector, Info, "Collector "+e.Collector+" failed", e.Message)
	}
}
