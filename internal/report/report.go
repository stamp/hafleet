// Package report defines the status report an agent sends to the server.
// It is shared by the server and all agents, so changes here must stay
// backwards compatible within a schema version.
package report

import (
	"errors"
	"fmt"
	"time"
)

// SchemaVersion is the current report schema version.
const SchemaVersion = 1

// Agent kinds.
const (
	KindHAOS  = "haos"
	KindLinux = "linux"
)

// Component types.
const (
	ComponentOS              = "os"
	ComponentKernel          = "kernel"
	ComponentOSPackageSet    = "os-package-set"
	ComponentContainer       = "container"
	ComponentHACore          = "ha-core"
	ComponentHASupervisor    = "ha-supervisor"
	ComponentHAApp           = "ha-app"
	ComponentHAUpdateEntity  = "ha-update-entity"
	ComponentContainerEngine = "container-engine"
)

// Report is a full snapshot of a host, sent on every interval.
type Report struct {
	Schema          int              `json:"schema"`
	Agent           Agent            `json:"agent"`
	Host            Host             `json:"host"`
	CollectedAt     time.Time        `json:"collected_at"`
	Components      []Component      `json:"components,omitempty"`
	UpdatePolicy    *UpdatePolicy    `json:"update_policy,omitempty"`
	RebootRequired  *RebootRequired  `json:"reboot_required,omitempty"`
	Backups         []Backup         `json:"backups,omitempty"`
	BackupLocations []BackupLocation `json:"backup_locations,omitempty"`
	Health          Health           `json:"health"`
	Errors          []CollectorError `json:"errors,omitempty"`
}

// Agent identifies the agent that produced the report.
type Agent struct {
	Kind    string `json:"kind"`
	Version string `json:"version"`
}

// Host describes the machine itself.
type Host struct {
	Hostname      string `json:"hostname"`
	OS            string `json:"os,omitempty"`         // pretty name, e.g. "Ubuntu 24.04.3 LTS"
	OSID          string `json:"os_id,omitempty"`      // e.g. "ubuntu", "haos"
	OSVersion     string `json:"os_version,omitempty"` // e.g. "24.04"
	Kernel        string `json:"kernel,omitempty"`
	Arch          string `json:"arch,omitempty"`
	UptimeSeconds int64  `json:"uptime_s,omitempty"`
}

// Component is anything with a version on the host.
type Component struct {
	Type            string `json:"type"`
	Name            string `json:"name"`
	Installed       string `json:"installed,omitempty"`
	Latest          string `json:"latest,omitempty"`
	UpdateAvailable bool   `json:"update_available,omitempty"`
	Image           string `json:"image,omitempty"`
	Digest          string `json:"digest,omitempty"`
	Pending         int    `json:"pending,omitempty"`
	PendingSecurity int    `json:"pending_security,omitempty"`
	// Details lists item names, e.g. packages with pending security updates.
	Details []string          `json:"details,omitempty"`
	Extra   map[string]string `json:"extra,omitempty"`
}

// UpdatePolicy describes how a Linux host updates itself (unattended-upgrades).
type UpdatePolicy struct {
	Installed           bool       `json:"installed"`
	UnattendedUpgrades  bool       `json:"unattended_upgrades"`
	TimersEnabled       bool       `json:"timers_enabled"`
	AutoReboot          bool       `json:"auto_reboot"`
	AutoRebootTime      string     `json:"auto_reboot_time,omitempty"`
	AutoRebootWithUsers bool       `json:"auto_reboot_with_users,omitempty"`
	Origins             []string   `json:"origins,omitempty"`
	LastRun             *time.Time `json:"last_run,omitempty"`
	LastResult          string     `json:"last_result,omitempty"`
	LastUpgraded        int        `json:"last_upgraded,omitempty"`
	// Schedule is OnCalendar= of apt-daily-upgrade.timer, which starts
	// unattended-upgrades (agent 1.1+).
	Schedule []string `json:"schedule,omitempty"`
	// RandomDelaySeconds is the timer's RandomizedDelaySec=: each run
	// starts up to this long after the scheduled time.
	RandomDelaySeconds int `json:"random_delay_s,omitempty"`
	// NextRun is the next scheduled start, before the random delay.
	NextRun *time.Time `json:"next_run,omitempty"`
	// LastTriggered is when the timer last started the upgrade service.
	LastTriggered *time.Time `json:"last_triggered,omitempty"`
}

// RebootRequired mirrors /var/run/reboot-required.
type RebootRequired struct {
	Required bool       `json:"required"`
	Since    *time.Time `json:"since,omitempty"`
	Packages []string   `json:"packages,omitempty"`
}

// Backup is one backup source on the host.
type Backup struct {
	Type          string     `json:"type"` // ha-backup, restic, statusfile
	Name          string     `json:"name,omitempty"`
	Location      string     `json:"location,omitempty"`
	Offsite       bool       `json:"offsite"`
	LastSuccess   *time.Time `json:"last_success,omitempty"`
	LastAttempt   *time.Time `json:"last_attempt,omitempty"`
	LastAttemptOK *bool      `json:"last_attempt_ok,omitempty"`
	// Schedule and NextAttempt describe automatic backups when the source
	// has a schedule (Home Assistant), so the server knows how old the
	// last backup may be.
	Schedule    *BackupSchedule `json:"schedule,omitempty"`
	NextAttempt *time.Time      `json:"next_attempt,omitempty"`
	// SizeBytes is the size of the latest backup, when known.
	SizeBytes uint64 `json:"size_bytes,omitempty"`
}

// BackupLocation is one place backups are kept, with what is stored there
// (Home Assistant backup agents: this host, a NAS, a cloud bucket). It is
// informational; the checks use Backups.
type BackupLocation struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Offsite     bool       `json:"offsite"`
	Automatic   bool       `json:"automatic"` // automatic backups are stored here
	Count       int        `json:"count"`
	TotalBytes  uint64     `json:"total_bytes"`
	Latest      *time.Time `json:"latest,omitempty"`
	LatestBytes uint64     `json:"latest_bytes,omitempty"`
}

// BackupSchedule is Home Assistant's automatic backup schedule.
type BackupSchedule struct {
	Recurrence string   `json:"recurrence"`     // daily, custom_days, never
	Days       []string `json:"days,omitempty"` // mon..sun, for custom_days
	Time       string   `json:"time,omitempty"` // HH:MM, empty for HA's default time
}

// Health holds general host health signals.
type Health struct {
	DiskFreePct *float64 `json:"disk_free_pct,omitempty"`
	// DiskTotalBytes and DiskFreeBytes describe the data disk (agent 0.5+).
	DiskTotalBytes uint64   `json:"disk_total_bytes,omitempty"`
	DiskFreeBytes  uint64   `json:"disk_free_bytes,omitempty"`
	Issues         []string `json:"issues,omitempty"`
}

// CollectorError records a collector that failed, so a partial report is
// still useful and the failure is visible on the server.
type CollectorError struct {
	Collector string `json:"collector"`
	Message   string `json:"message"`
}

// Validate checks the fields the server depends on.
func (r *Report) Validate() error {
	var errs []error
	if r.Schema < 1 || r.Schema > SchemaVersion {
		errs = append(errs, fmt.Errorf("unsupported schema %d", r.Schema))
	}
	switch r.Agent.Kind {
	case KindHAOS, KindLinux:
	default:
		errs = append(errs, fmt.Errorf("unknown agent kind %q", r.Agent.Kind))
	}
	if r.Host.Hostname == "" {
		errs = append(errs, errors.New("host.hostname is required"))
	}
	if r.CollectedAt.IsZero() {
		errs = append(errs, errors.New("collected_at is required"))
	}
	for i, c := range r.Components {
		if c.Type == "" || c.Name == "" {
			errs = append(errs, fmt.Errorf("components[%d]: type and name are required", i))
		}
	}
	return errors.Join(errs...)
}
