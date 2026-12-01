// Package haos collects versions, updates, backups and health from the
// Home Assistant Supervisor API. It runs inside the hafleet HA app, which
// gets SUPERVISOR_TOKEN and access to http://supervisor.
package haos

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/stamp/hafleet/internal/report"
)

// DefaultURL is the Supervisor API as seen from an HA app.
const DefaultURL = "http://supervisor"

// Collector implements collect.Collector.
type Collector struct {
	URL   string
	Token string
	HTTP  *http.Client
}

func (Collector) Name() string { return "haos-supervisor" }

type envelope struct {
	Result  string          `json:"result"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

func (c Collector) get(ctx context.Context, path string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.URL, "/")+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	var env envelope
	if err := json.Unmarshal(body, &env); err != nil {
		return fmt.Errorf("%s: status %d: %w", path, resp.StatusCode, err)
	}
	if resp.StatusCode != http.StatusOK || env.Result != "ok" {
		return fmt.Errorf("%s: status %d: %s", path, resp.StatusCode, env.Message)
	}
	return json.Unmarshal(env.Data, v)
}

type versionInfo struct {
	Version         string `json:"version"`
	VersionLatest   string `json:"version_latest"`
	UpdateAvailable bool   `json:"update_available"`
	Image           string `json:"image"` // Core and Supervisor container images
	Board           string `json:"board"` // OS only, e.g. "rpi4-64" or "rockpi-4b"
}

type hostInfo struct {
	Hostname        string  `json:"hostname"`
	OperatingSystem string  `json:"operating_system"`
	Kernel          string  `json:"kernel"`
	DiskTotal       float64 `json:"disk_total"`
	DiskFree        float64 `json:"disk_free"`
}

type info struct {
	Arch    string `json:"arch"`
	Machine string `json:"machine"`
}

type addon struct {
	Name            string `json:"name"`
	Slug            string `json:"slug"`
	Version         string `json:"version"`
	VersionLatest   string `json:"version_latest"`
	UpdateAvailable bool   `json:"update_available"`
	State           string `json:"state"`
}

type backup struct {
	Slug      string    `json:"slug"`
	Name      string    `json:"name"`
	Date      time.Time `json:"date"`
	Type      string    `json:"type"`
	Location  *string   `json:"location"`
	Locations []*string `json:"locations"`
}

type resolution struct {
	Unhealthy   []string `json:"unhealthy"`
	Unsupported []string `json:"unsupported"`
	Issues      []struct {
		Type    string `json:"type"`
		Context string `json:"context"`
	} `json:"issues"`
}

func (c Collector) Collect(ctx context.Context, r *report.Report) error {
	var errs []error
	try := func(err error) bool {
		if err != nil {
			errs = append(errs, err)
			return false
		}
		return true
	}

	var hi hostInfo
	if try(c.get(ctx, "/host/info", &hi)) {
		r.Host.Hostname = hi.Hostname
		r.Host.OS = hi.OperatingSystem
		r.Host.OSID = "haos"
		r.Host.Kernel = hi.Kernel
		if hi.DiskTotal > 0 {
			pct := math.Round(hi.DiskFree/hi.DiskTotal*1000) / 10
			r.Health.DiskFreePct = &pct
			// The Supervisor reports GiB with one decimal.
			r.Health.DiskTotalBytes = uint64(hi.DiskTotal * (1 << 30))
			r.Health.DiskFreeBytes = uint64(hi.DiskFree * (1 << 30))
		}
	}

	var in info
	if try(c.get(ctx, "/info", &in)) {
		r.Host.Arch = in.Arch
	}

	for _, v := range []struct{ path, typ, name string }{
		{"/os/info", report.ComponentOS, "haos"},
		{"/core/info", report.ComponentHACore, "core"},
		{"/supervisor/info", report.ComponentHASupervisor, "supervisor"},
	} {
		var vi versionInfo
		if try(c.get(ctx, v.path, &vi)) {
			comp := report.Component{
				Type: v.typ, Name: v.name, Installed: vi.Version, Latest: vi.VersionLatest, UpdateAvailable: vi.UpdateAvailable,
			}
			if vi.Board != "" {
				// Unofficial builds have their own boards and releases.
				comp.Extra = map[string]string{"board": vi.Board}
			}
			if vi.Image != "" && vi.Version != "" && v.typ != report.ComponentOS {
				comp.Image = vi.Image + ":" + vi.Version // scanned for vulnerabilities on the server
			}
			r.Components = append(r.Components, comp)
			if v.typ == report.ComponentOS {
				r.Host.OSVersion = vi.Version
			}
		}
	}

	var addons struct {
		Addons []addon `json:"addons"`
	}
	if try(c.get(ctx, "/addons", &addons)) {
		for _, a := range addons.Addons {
			r.Components = append(r.Components, report.Component{
				Type: report.ComponentHAApp, Name: a.Slug, Installed: a.Version, Latest: a.VersionLatest,
				UpdateAvailable: a.UpdateAvailable,
				Extra:           map[string]string{"title": a.Name, "state": a.State},
			})
		}
	}

	var backups struct {
		Backups []backup `json:"backups"`
	}
	if try(c.get(ctx, "/backups", &backups)) {
		if b := latestFull(backups.Backups); b != nil {
			t := b.Date.UTC()
			loc := locationOf(b)
			r.Backups = append(r.Backups, report.Backup{
				Type: "ha-backup", Name: b.Name, Location: loc, LastSuccess: &t,
				// Any location other than the local disk counts as offsite.
				Offsite: strings.Trim(strings.ReplaceAll(loc, "local", ""), ",") != "",
			})
		} else {
			r.Backups = append(r.Backups, report.Backup{Type: "ha-backup"})
		}
	}

	var res resolution
	if try(c.get(ctx, "/resolution/info", &res)) {
		for _, u := range res.Unhealthy {
			r.Health.Issues = append(r.Health.Issues, "unhealthy: "+u)
		}
		for _, u := range res.Unsupported {
			r.Health.Issues = append(r.Health.Issues, "unsupported: "+u)
		}
		for _, i := range res.Issues {
			r.Health.Issues = append(r.Health.Issues, "issue: "+i.Type+"/"+i.Context)
		}
	}
	return errors.Join(errs...)
}

func latestFull(bs []backup) *backup {
	var full []backup
	for _, b := range bs {
		if b.Type == "full" {
			full = append(full, b)
		}
	}
	if len(full) == 0 {
		return nil
	}
	sort.Slice(full, func(i, j int) bool { return full[i].Date.After(full[j].Date) })
	return &full[0]
}

// locationOf returns the backup's storage locations; null means local.
func locationOf(b *backup) string {
	locs := b.Locations
	if len(locs) == 0 {
		locs = []*string{b.Location}
	}
	var names []string
	for _, l := range locs {
		if l == nil {
			names = append(names, "local")
		} else {
			names = append(names, *l)
		}
	}
	return strings.Join(names, ",")
}
