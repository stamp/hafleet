// Package apt collects pending package updates, the unattended-upgrades
// policy and whether a reboot is required on Debian and Ubuntu hosts. It
// only reads files; it never runs apt.
package apt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/stamp/hafleet/internal/agent/hostfs"
	"github.com/stamp/hafleet/internal/report"
)

// Collector implements collect.Collector.
type Collector struct {
	FS hostfs.FS
	// Now returns the current time; nil means time.Now (tests).
	Now func() time.Time
}

func (c Collector) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (Collector) Name() string { return "apt" }

const (
	dpkgStatus    = "/var/lib/dpkg/status"
	listsDir      = "/var/lib/apt/lists"
	periodicStamp = "/var/lib/apt/periodic/update-success-stamp"
	aptConfDir    = "/etc/apt/apt.conf.d"
	aptConfMain   = "/etc/apt/apt.conf"
	uuLog         = "/var/log/unattended-upgrades/unattended-upgrades.log"
	rebootFile    = "/var/run/reboot-required"
	timersWants   = "/etc/systemd/system/timers.target.wants"
	unitDir       = "/etc/systemd/system"
	maxSecNames   = 50
)

func (c Collector) Collect(_ context.Context, r *report.Report) error {
	if !c.FS.Exists(dpkgStatus) {
		return nil // not a dpkg-based host; nothing to report
	}
	f, err := c.FS.Open(dpkgStatus)
	if err != nil {
		return err
	}
	installed, err := parseStatus(f)
	f.Close()
	if err != nil {
		return fmt.Errorf("dpkg status: %w", err)
	}
	var errs []error
	if err := c.collectPending(r, installed); err != nil {
		errs = append(errs, err)
	}
	if err := c.collectPolicy(r, installed); err != nil {
		errs = append(errs, err)
	}
	if err := c.collectReboot(r); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (c Collector) collectPending(r *report.Report, installed map[string]installedPkg) error {
	dir, err := c.FS.Resolve(listsDir)
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("apt lists: %w", err)
	}
	var lists []listFile
	var newest time.Time
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), "InRelease") || strings.HasSuffix(e.Name(), "_Release") {
			if info, err := e.Info(); err == nil && info.ModTime().After(newest) {
				newest = info.ModTime()
			}
		}
		if lf, ok := classifyList(e.Name()); ok {
			lists = append(lists, lf)
		}
	}
	if info, err := c.FS.Stat(periodicStamp); err == nil && info.ModTime().After(newest) {
		newest = info.ModTime()
	}

	notAuto := map[string]bool{}
	for i, lf := range lists {
		if lf.Release == "" {
			continue
		}
		v, ok := notAuto[lf.Release]
		if !ok {
			v = releaseNotAutomatic(path.Join(dir, lf.Release))
			notAuto[lf.Release] = v
		}
		lists[i].NotAutomatic = v
	}

	res, listErrs := computePending(installed, lists, func(lf listFile) (io.ReadCloser, error) {
		return openList(path.Join(dir, lf.Name))
	})

	comp := report.Component{
		Type:            report.ComponentOSPackageSet,
		Name:            "apt",
		Pending:         res.Pending,
		PendingSecurity: len(res.Security),
		Extra: map[string]string{
			"installed": strconv.Itoa(len(installed)),
			"indexes":   strconv.Itoa(len(lists)),
		},
	}
	if res.Held > 0 {
		comp.Extra["held"] = strconv.Itoa(res.Held)
	}
	if res.Phased > 0 {
		comp.Extra["phased"] = strconv.Itoa(res.Phased)
	}
	if !newest.IsZero() {
		comp.Extra["lists_updated"] = newest.UTC().Format(time.RFC3339)
	}
	comp.Details = res.Security
	if len(comp.Details) > maxSecNames {
		comp.Details = comp.Details[:maxSecNames]
	}
	r.Components = append(r.Components, comp)

	if len(listErrs) > 0 {
		return fmt.Errorf("apt lists: %w", errors.Join(listErrs...))
	}
	return nil
}

func (c Collector) loadConfig() (*Config, error) {
	cfg := NewConfig()
	var errs []error
	if entries, err := c.FS.ReadDir(aptConfDir); err == nil {
		var names []string
		for _, e := range entries {
			if !e.IsDir() {
				names = append(names, e.Name())
			}
		}
		for _, n := range SortConfigFiles(names) {
			b, err := c.FS.ReadFile(path.Join(aptConfDir, n))
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if err := cfg.Parse(string(b)); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", n, err))
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		errs = append(errs, err)
	}
	if b, err := c.FS.ReadFile(aptConfMain); err == nil {
		if err := cfg.Parse(string(b)); err != nil {
			errs = append(errs, fmt.Errorf("apt.conf: %w", err))
		}
	}
	return cfg, errors.Join(errs...)
}

// releaseNotAutomatic reads an archive's InRelease or Release file (given
// the common name prefix) and reports whether it is marked NotAutomatic.
func releaseNotAutomatic(prefix string) bool {
	for _, name := range []string{prefix + "InRelease", prefix + "Release"} {
		f, err := os.Open(name)
		if err != nil {
			continue
		}
		defer f.Close()
		notAuto := false
		_ = stanzas(io.LimitReader(f, 1<<20), map[string]bool{"NotAutomatic": true}, func(m map[string]string) {
			if strings.EqualFold(m["NotAutomatic"], "yes") {
				notAuto = true
			}
		})
		return notAuto
	}
	return false
}

// timerEnabled reports whether a systemd timer is enabled and not masked.
func (c Collector) timerEnabled(unit string) bool {
	if t, err := c.FS.LinkTarget(path.Join(unitDir, unit)); err == nil && t == "/dev/null" {
		return false
	}
	return c.FS.Exists(path.Join(timersWants, unit)) || c.FS.Exists(path.Join("/usr/lib/systemd/system/timers.target.wants", unit))
}

func (c Collector) collectPolicy(r *report.Report, installed map[string]installedPkg) error {
	hasUU := false
	for _, p := range installed {
		if p.Name == "unattended-upgrades" {
			hasUU = true
			break
		}
	}

	cfg, cfgErr := c.loadConfig()
	periodic := cfg.Bool("APT::Periodic::Enable", true)
	p := &report.UpdatePolicy{
		Installed:           hasUU,
		UnattendedUpgrades:  hasUU && periodic && cfg.Enabled("APT::Periodic::Unattended-Upgrade") && cfg.Enabled("APT::Periodic::Update-Package-Lists"),
		TimersEnabled:       c.timerEnabled("apt-daily.timer") && c.timerEnabled("apt-daily-upgrade.timer"),
		AutoReboot:          cfg.Bool("Unattended-Upgrade::Automatic-Reboot", false),
		AutoRebootTime:      cfg.Get("Unattended-Upgrade::Automatic-Reboot-Time", "now"),
		AutoRebootWithUsers: cfg.Bool("Unattended-Upgrade::Automatic-Reboot-WithUsers", true),
		Origins:             append(cfg.List("Unattended-Upgrade::Allowed-Origins"), cfg.List("Unattended-Upgrade::Origins-Pattern")...),
	}
	if !hasUU {
		p.AutoReboot = false
	}

	if lf, err := c.FS.Open(uuLog); err == nil {
		run, err := parseUnattendedLog(lf, c.hostLocation())
		lf.Close()
		if err == nil && run != nil {
			t := run.Start
			p.LastRun, p.LastResult, p.LastUpgraded = &t, run.Result, run.Upgraded
		}
	}
	if t, ok := c.readTimer("apt-daily-upgrade.timer"); ok {
		p.Schedule, p.RandomDelaySeconds, p.LastTriggered = t.Calendars, int(t.RandomDelay.Seconds()), t.LastTrigger
		// Calendar times are in the host's time zone.
		if n, ok := nextRun(t.Calendars, c.now().In(c.hostLocation())); ok {
			n = n.UTC()
			p.NextRun = &n
		}
	}
	r.UpdatePolicy = p
	return cfgErr
}

// hostLocation returns the host's time zone from /etc/localtime, falling
// back to UTC.
func (c Collector) hostLocation() *time.Location {
	if b, err := c.FS.ReadFile("/etc/localtime"); err == nil {
		if loc, err := time.LoadLocationFromTZData("host", b); err == nil {
			return loc
		}
	}
	return time.UTC
}

func (c Collector) collectReboot(r *report.Report) error {
	info, err := c.FS.Stat(rebootFile)
	if errors.Is(err, fs.ErrNotExist) {
		r.RebootRequired = &report.RebootRequired{Required: false}
		return nil
	}
	if err != nil {
		return err
	}
	since := info.ModTime().UTC()
	rr := &report.RebootRequired{Required: true, Since: &since}
	if b, err := c.FS.ReadFile(rebootFile + ".pkgs"); err == nil {
		seen := map[string]bool{}
		for _, p := range strings.Fields(string(b)) {
			if !seen[p] {
				seen[p] = true
				rr.Packages = append(rr.Packages, p)
			}
		}
	}
	r.RebootRequired = rr
	return nil
}
