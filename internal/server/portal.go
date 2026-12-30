package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/stamp/hafleet/internal/api"
	"github.com/stamp/hafleet/internal/imageref"
	"github.com/stamp/hafleet/internal/report"
	"github.com/stamp/hafleet/internal/server/alerts"
	"github.com/stamp/hafleet/internal/server/status"
	"github.com/stamp/hafleet/internal/server/store"
)

// --- shared helpers ----------------------------------------------------------

// fmtBytes formats a size with decimal units, as disks and buckets are sold.
func fmtBytes(n uint64) string {
	switch {
	case n >= 1e12:
		return fmt.Sprintf("%.1f TB", float64(n)/1e12)
	case n >= 1e9:
		return fmt.Sprintf("%.1f GB", float64(n)/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%.0f MB", float64(n)/1e6)
	case n >= 1e3:
		return fmt.Sprintf("%.0f kB", float64(n)/1e3)
	}
	return fmt.Sprintf("%d B", n)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

func hostSub(h store.HostSummary, r *report.Report) string {
	parts := []string{}
	if h.Hostname != "" && h.Hostname != h.DisplayName() {
		parts = append(parts, h.Hostname)
	} else if h.Name != "" && h.Hostname != "" {
		parts = append(parts, h.Hostname)
	}
	if r != nil && r.Host.OS != "" {
		os := r.Host.OS
		os = strings.Replace(os, "Home Assistant OS", "HAOS", 1)
		os = strings.TrimSuffix(os, " LTS")
		parts = append(parts, os)
		for _, c := range r.Components {
			if c.Type == report.ComponentContainerEngine && c.Name != "" {
				name := c.Name
				if len(name) > 0 {
					name = strings.ToUpper(name[:1]) + name[1:]
				}
				parts = append(parts, name)
				break
			}
		}
	}
	return strings.Join(parts, " · ")
}

// tagFilter returns the tag in the request (empty: all) and whether host
// carries it.
func tagMatch(tag string, h store.Host) bool {
	if tag == "" {
		return true
	}
	for _, t := range h.Tags {
		if t == tag {
			return true
		}
	}
	return false
}

// rowsFor evaluates every non-revoked host carrying tag.
func (s *Server) rowsFor(ctx context.Context, tag string) ([]hostRow, error) {
	hosts, err := s.store.ListHosts(ctx)
	if err != nil {
		return nil, err
	}
	rows := make([]hostRow, 0, len(hosts))
	for _, h := range hosts {
		if h.Revoked || !tagMatch(tag, h.Host) {
			continue
		}
		rows = append(rows, s.evaluate(ctx, h))
	}
	return rows, nil
}

func (s *Server) tagNames(ctx context.Context) []string {
	tags, err := s.store.ListTags(ctx)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(tags))
	for _, t := range tags {
		out = append(out, t.Name)
	}
	return out
}

// verView is a version split for display.
type verView struct {
	Same, Diff, Kind string
}

func verOf(shown, other string) verView {
	d := status.DiffVersions(shown, other)
	return verView{Same: d.Same, Diff: d.Diff, Kind: d.Kind}
}

// compareVersions orders dotted versions numerically where it can.
func compareVersions(a, b string) int {
	pa := strings.FieldsFunc(strings.TrimPrefix(a, "v"), func(r rune) bool { return r == '.' || r == '-' })
	pb := strings.FieldsFunc(strings.TrimPrefix(b, "v"), func(r rune) bool { return r == '.' || r == '-' })
	for i := 0; i < len(pa) && i < len(pb); i++ {
		na, ea := strconv.Atoi(pa[i])
		nb, eb := strconv.Atoi(pb[i])
		switch {
		case ea == nil && eb == nil && na != nb:
			if na < nb {
				return -1
			}
			return 1
		case (ea != nil || eb != nil) && pa[i] != pb[i]:
			return strings.Compare(pa[i], pb[i])
		}
	}
	return len(pa) - len(pb)
}

// --- fleet ----------------------------------------------------------------------

type cellView struct {
	Level string // ok, info, warn, crit, none
	Text  string
	Sub   string
	Chip  bool
}

type fleetRow struct {
	Row     hostRow
	Name    string
	Sub     string
	Level   string
	Online  cellView
	Updates cellView
	Backup  cellView
	Health  cellView
}

func (s *Server) fleetRowOf(row hostRow, now time.Time) fleetRow {
	h := row.Host
	fr := fleetRow{Row: row, Name: h.DisplayName(), Sub: hostSub(h, row.Report), Level: row.Status.Worst("").String()}
	fr.Online = cellView{Level: row.Status.Worst(status.AreaOnline).String(), Text: since(now, h.LastSeen)}
	if fr.Online.Level == "ok" && h.LastSeen.IsZero() {
		fr.Online.Level = "none"
	}

	// Updates: count what can be updated.
	n, sec, pkgs, kinds := 0, 0, 0, map[string]int{}
	if row.Report != nil {
		for _, c := range row.Report.Components {
			switch c.Type {
			case report.ComponentOSPackageSet:
				pkgs += c.Pending
				sec += c.PendingSecurity
			case report.ComponentContainer:
				if remote := row.RemoteDigests[c.Image]; remote != "" && c.Digest != "" && remote != c.Digest {
					n++
					kinds["containers"]++
				}
			default:
				if c.UpdateAvailable {
					n++
					switch c.Type {
					case report.ComponentOS:
						kinds["OS"]++
					case report.ComponentHACore:
						kinds["Core"]++
					case report.ComponentHASupervisor:
						kinds["Supervisor"]++
					default:
						kinds["apps"]++
					}
				}
			}
		}
	}
	switch {
	case row.Report == nil:
		fr.Updates = cellView{Level: "none", Text: "unknown"}
	case sec > 0:
		fr.Updates = cellView{Level: "crit", Chip: true, Text: plural(sec, "security update", "security updates"), Sub: plural(pkgs, "package", "packages")}
	case n+pkgs > 0:
		var parts []string
		for _, k := range []string{"OS", "Core", "Supervisor", "apps", "containers"} {
			if kinds[k] > 0 {
				if k == "apps" || k == "containers" {
					parts = append(parts, plural(kinds[k], strings.TrimSuffix(k, "s"), k))
				} else {
					parts = append(parts, k)
				}
			}
		}
		if pkgs > 0 {
			parts = append(parts, plural(pkgs, "package", "packages"))
		}
		lv := row.Status.Worst(status.AreaUpdates).String()
		if lv == "ok" {
			lv = "info"
		}
		fr.Updates = cellView{Level: lv, Chip: true, Text: plural(n+pkgs, "update", "updates"), Sub: strings.Join(parts, ", ")}
	default:
		fr.Updates = cellView{Level: "ok", Text: "up to date"}
	}
	if r := row.Report; r != nil {
		for _, c := range r.Components {
			if c.Type == report.ComponentOSPackageSet && c.Extra["reboot_required"] == "true" {
				fr.Updates.Sub = strings.TrimPrefix(fr.Updates.Sub+" · reboot needed", " · ")
			}
		}
		if r.RebootRequired != nil && r.RebootRequired.Required && !strings.Contains(fr.Updates.Sub, "reboot") {
			fr.Updates.Sub = strings.TrimPrefix(fr.Updates.Sub+" · reboot needed", " · ")
		}
	}

	// Backup: newest automatic backup, with schedule and where.
	fr.Backup = cellView{Level: row.Status.Worst(status.AreaBackup).String(), Text: row.Status.Backup}
	if fr.Backup.Text == "" || fr.Backup.Text == "never" {
		fr.Backup.Text = "no backups"
	}
	if r := row.Report; r != nil {
		var sub []string
		for _, b := range r.Backups {
			if b.Type == "ha-backup" && b.Schedule != nil {
				if every := status.ScheduleInterval(b.Schedule); every == 24*time.Hour {
					sub = append(sub, "daily")
				} else if every == 7*24*time.Hour {
					sub = append(sub, "weekly")
				} else if every > 0 {
					sub = append(sub, "every "+status.Age(every))
				}
			}
		}
		off := false
		for _, b := range r.Backups {
			off = off || b.Offsite
		}
		if off {
			sub = append(sub, "offsite")
		} else if len(r.Backups) > 0 {
			sub = append(sub, "local only")
		}
		fr.Backup.Sub = strings.Join(sub, " · ")
	}

	// Health: the worst active problem, or how many are acknowledged.
	fr.Health = cellView{Level: row.Status.Worst(status.AreaHealth).String(), Text: strings.TrimPrefix(row.Status.Top(status.AreaHealth), "Home Assistant: ")}
	if fr.Health.Text == "" {
		fr.Health.Text = "ok"
		if n := len(row.Status.SilencedProblems()); n > 0 {
			fr.Health = cellView{Level: "none", Text: plural(n, "acknowledged", "acknowledged")}
		}
	}
	if fr.Online.Level == "crit" || fr.Online.Level == "warn" {
		fr.Online.Text = "● " + fr.Online.Text
	}
	return fr
}

func since(now, t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	if a := status.Age(now.Sub(t)); a != "now" {
		return a + " ago"
	}
	return "just now"
}

type tileView struct {
	Label, Value, Sub, Level, Href string
}

func (s *Server) fleetPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tag := r.URL.Query().Get("tag")
	rows, err := s.rowsFor(ctx, tag)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	now := s.now()
	list := make([]fleetRow, 0, len(rows))
	crit, warn, updates, security, backupOK, backupAll := 0, 0, 0, 0, 0, 0
	critHosts := map[string]bool{}
	warnHosts := map[string]bool{}
	var firstCrit string
	for _, row := range rows {
		fr := s.fleetRowOf(row, now)
		list = append(list, fr)
		for _, p := range row.Status.Problems() {
			switch p.Level {
			case status.Crit:
				crit++
				critHosts[row.Host.ID] = true
				if firstCrit == "" {
					firstCrit = fr.Name + ": " + p.Title
				}
			case status.Warn:
				warn++
				warnHosts[row.Host.ID] = true
			}
		}
		if row.Report != nil {
			for _, c := range row.Report.Components {
				if c.Type == report.ComponentOSPackageSet {
					updates += c.Pending
					security += c.PendingSecurity
				} else if c.UpdateAvailable {
					updates++
				}
			}
			if len(row.Report.Backups) > 0 {
				backupAll++
				if row.Status.Worst(status.AreaBackup) < status.Warn {
					backupOK++
				}
			}
		}
	}
	sort.SliceStable(list, func(i, j int) bool {
		wi, wj := list[i].Row.Status.Worst(""), list[j].Row.Status.Worst("")
		if wi != wj {
			return wi > wj
		}
		return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name)
	})
	tiles := []tileView{
		{Label: "Critical", Value: strconv.Itoa(crit), Sub: firstCrit, Level: "crit"},
		{Label: "Warnings", Value: strconv.Itoa(warn), Sub: "on " + plural(len(warnHosts), "host", "hosts"), Level: "warn"},
		{Label: "Updates", Value: strconv.Itoa(updates), Sub: "see the version matrix", Href: "/versions", Level: "ok"},
		{Label: "Backups", Value: fmt.Sprintf("%d/%d", backupOK, backupAll), Sub: "on schedule", Level: "ok"},
	}
	if crit == 0 {
		tiles[0].Level, tiles[0].Sub = "ok", "nothing critical"
	}
	if warn == 0 {
		tiles[1].Level, tiles[1].Sub = "ok", "no warnings"
	}
	if security > 0 {
		tiles[2].Sub = plural(security, "security update", "security updates") + " · see the matrix"
		tiles[2].Level = "crit"
	}
	if backupOK < backupAll {
		tiles[3].Level = "warn"
	}
	reporting := 0
	for _, row := range rows {
		if row.Status.Worst(status.AreaOnline) < status.Warn && !row.Host.LastSeen.IsZero() {
			reporting++
		}
	}
	s.page(w, r, "fleet.html", "Fleet", "fleet", map[string]any{
		"Rows": list, "Tiles": tiles, "Tag": tag, "Tags": s.tagNames(ctx), "Now": now, "Prefs": "fleet",
		"Summary": fmt.Sprintf("%s · %d reporting", plural(len(rows), "host", "hosts"), reporting),
	})
}

// --- version matrix ----------------------------------------------------------

type matrixHost struct {
	ID, Name, Sub, Level, Badge string
	Stale                       bool
}

type matrixCell struct {
	Present bool
	Class   string // ok, diff, bad
	Ver     verView
	Text    string
	Title   string
	Stale   bool
	Behind  bool
}

type matrixRow struct {
	Name, Latest, Count string
	Behind              int
	Cells               []matrixCell
}

type matrixSection struct {
	Title string
	Rows  []matrixRow
}

var versionGroups = []struct{ Key, Title string }{
	{"platform", "Platform"}, {"apps", "Apps"}, {"hacs", "HACS"}, {"devices", "Devices and integrations"}, {"containers", "Containers"},
}

func componentGroup(c report.Component) string {
	switch c.Type {
	case report.ComponentOS, report.ComponentHACore, report.ComponentHASupervisor, report.ComponentOSPackageSet, report.ComponentContainerEngine:
		return "platform"
	case report.ComponentHAApp:
		return "apps"
	case report.ComponentHAUpdateEntity:
		if c.Extra["platform"] == "hacs" {
			return "hacs"
		}
		return "devices"
	case report.ComponentContainer:
		return "containers"
	}
	return ""
}

// matrixKey groups the same software across hosts.
func matrixKey(c report.Component) (key, label string) {
	switch c.Type {
	case report.ComponentOS:
		if strings.EqualFold(c.Name, "haos") {
			return "os:haos", "Home Assistant OS"
		}
		return "os:" + c.Name, c.Name
	case report.ComponentHACore:
		return "core", "Home Assistant Core"
	case report.ComponentHASupervisor:
		return "supervisor", "Supervisor"
	case report.ComponentOSPackageSet:
		return "pkgs", "OS packages"
	case report.ComponentContainerEngine:
		return "engine:" + c.Name, c.Name
	case report.ComponentContainer:
		repo := imageref.Parse(c.Image).Repository
		if repo == "" {
			repo = c.Name
		}
		return "img:" + repo, repo
	case report.ComponentHAApp:
		// Apps from the same repository share the slug after the prefix.
		slug := c.Name
		if i := strings.Index(slug, "_"); i > 0 && i < 9 {
			slug = slug[i+1:]
		}
		return "app:" + slug, componentLabel(c)
	}
	return string(c.Type) + ":" + c.Name, strings.TrimSuffix(componentLabel(c), " Update")
}

// versionLike reports whether an image tag looks like a version (2.6.3,
// v1.2, 2026.11.3) rather than a channel (latest, stable).
func versionLike(tag string) bool {
	t := strings.TrimPrefix(tag, "v")
	return t != "" && t[0] >= '0' && t[0] <= '9' && strings.Contains(t, ".")
}

func imageTagOf(img string) string {
	ref := imageref.Parse(img)
	if ref.Tag != "" {
		return ref.Tag
	}
	return "latest"
}

func (s *Server) versionsPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	tag, group, onlyDiff := q.Get("tag"), q.Get("group"), q.Get("diff") == "1"
	if group == "" {
		group = "all"
	}
	rows, err := s.rowsFor(ctx, tag)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	sort.SliceStable(rows, func(i, j int) bool {
		return strings.ToLower(rows[i].Host.DisplayName()) < strings.ToLower(rows[j].Host.DisplayName())
	})
	hosts := make([]matrixHost, len(rows))
	for i, row := range rows {
		lv := row.Status.Worst("")
		stale := row.Status.Worst(status.AreaOnline) >= status.Warn
		badge := lv.String()
		if stale {
			badge = "not reporting"
		}
		hosts[i] = matrixHost{ID: row.Host.ID, Name: row.Host.DisplayName(), Sub: strings.Join(row.Host.Tags, ", "), Level: lv.String(), Badge: badge, Stale: stale}
		if row.Report != nil {
			if row.Report.Agent.Kind == report.KindHAOS {
				hosts[i].Sub = strings.TrimPrefix(hosts[i].Sub+" · HAOS", " · ")
			}
		}
	}

	type acc struct {
		group, label string
		order        int
		latest       map[string]int
		cells        []*report.Component
	}
	byKey := map[string]*acc{}
	var keys []string
	for i, row := range rows {
		if row.Report == nil {
			continue
		}
		for ci := range row.Report.Components {
			c := &row.Report.Components[ci]
			g := componentGroup(*c)
			if g == "" || c.Type == report.ComponentContainer && c.Extra["state"] != "running" {
				continue
			}
			key, label := matrixKey(*c)
			a := byKey[key]
			if a == nil {
				a = &acc{group: g, label: label, latest: map[string]int{}, cells: make([]*report.Component, len(rows)), order: len(keys)}
				byKey[key] = a
				keys = append(keys, key)
			}
			if a.cells[i] == nil {
				a.cells[i] = c
			}
			if c.Latest != "" {
				a.latest[c.Latest]++
			} else if c.Type == report.ComponentContainer {
				// Containers have no "latest": the highest version tag
				// running anywhere stands in for it.
				if tag := imageTagOf(c.Image); versionLike(tag) {
					a.latest[tag]++
				}
			}
		}
	}

	sections := map[string]*matrixSection{}
	for _, key := range keys {
		a := byKey[key]
		if group != "all" && a.group != group {
			continue
		}
		latest := ""
		for v := range a.latest {
			if latest == "" || compareVersions(v, latest) > 0 {
				latest = v
			}
		}
		mr := matrixRow{Name: a.label, Latest: latest}
		present := 0
		for i, c := range a.cells {
			cell := matrixCell{Stale: hosts[i].Stale}
			if c == nil {
				cell.Title = hosts[i].Name + ": not installed"
				mr.Cells = append(mr.Cells, cell)
				continue
			}
			present++
			cell.Present = true
			switch c.Type {
			case report.ComponentOSPackageSet:
				switch {
				case c.PendingSecurity > 0 && securityWaiting(rows[i]):
					cell.Class, cell.Behind = "diff", true
					cell.Text = fmt.Sprintf("%d · %d security, waiting", c.Pending, c.PendingSecurity)
				case c.PendingSecurity > 0:
					cell.Class, cell.Behind = "bad", true
					cell.Text = fmt.Sprintf("%d · %d security", c.Pending, c.PendingSecurity)
				case c.Pending > 0:
					cell.Class, cell.Behind = "diff", true
					cell.Text = plural(c.Pending, "pending", "pending")
				default:
					cell.Class, cell.Text = "ok", "up to date"
				}
				cell.Title = hosts[i].Name + ": " + cell.Text
			case report.ComponentContainer:
				tag := imageTagOf(c.Image)
				remote := rows[i].RemoteDigests[c.Image]
				cell.Ver = verView{Same: tag}
				cell.Class = "ok"
				cell.Title = hosts[i].Name + ": " + c.Image
				if versionLike(tag) && latest != "" && tag != latest {
					cell.Ver = verOf(tag, latest)
					cell.Class, cell.Behind = "diff", true
					cell.Title += ", newest elsewhere " + latest
				} else if remote != "" && c.Digest != "" && remote != c.Digest {
					cell.Class, cell.Behind = "diff", true
					cell.Ver = verView{Same: tag + " ", Diff: "new image", Kind: "patch"}
					cell.Title += " (a newer image is published under this tag)"
				}
			default:
				inst := c.Installed
				target := latest
				if c.Latest != "" {
					target = c.Latest
				}
				if inst == "" {
					inst = "?"
				}
				cell.Ver = verOf(inst, target)
				cell.Class = "ok"
				if c.UpdateAvailable || (target != "" && inst != target && cell.Ver.Kind != "") {
					cell.Class, cell.Behind = "diff", true
					if cell.Ver.Kind == "" {
						cell.Ver.Kind = "patch"
					}
				}
				cell.Title = fmt.Sprintf("%s: %s", hosts[i].Name, inst)
				if target != "" {
					cell.Title += ", latest " + target
				}
			}
			if cell.Behind {
				mr.Behind++
			}
			mr.Cells = append(mr.Cells, cell)
		}
		switch {
		case mr.Behind > 0:
			mr.Count = fmt.Sprintf("%d of %d behind", mr.Behind, present)
		default:
			mr.Count = fmt.Sprintf("all %d current", present)
		}
		if onlyDiff && mr.Behind == 0 {
			continue
		}
		sec := sections[a.group]
		if sec == nil {
			sec = &matrixSection{}
			sections[a.group] = sec
		}
		sec.Rows = append(sec.Rows, mr)
	}
	var out []matrixSection
	for _, g := range versionGroups {
		sec := sections[g.Key]
		if sec == nil || len(sec.Rows) == 0 {
			continue
		}
		sec.Title = g.Title
		sort.SliceStable(sec.Rows, func(i, j int) bool {
			if sec.Rows[i].Behind != sec.Rows[j].Behind {
				return sec.Rows[i].Behind > sec.Rows[j].Behind
			}
			return strings.ToLower(sec.Rows[i].Name) < strings.ToLower(sec.Rows[j].Name)
		})
		out = append(out, *sec)
	}
	type groupLink struct {
		Key, Title, Href string
		On               bool
	}
	link := func(k, v string) string {
		v2 := url.Values{"tag": {tag}, "group": {group}}
		if onlyDiff {
			v2.Set("diff", "1")
		} else {
			v2.Set("diff", "0")
		}
		v2.Set(k, v)
		return "/versions?" + v2.Encode()
	}
	groups := []groupLink{{Key: "all", Title: "All", Href: link("group", "all"), On: group == "all"}}
	for _, g := range versionGroups {
		groups = append(groups, groupLink{Key: g.Key, Title: g.Title, Href: link("group", g.Key), On: group == g.Key})
	}
	diffHref := link("diff", "1")
	if onlyDiff {
		diffHref = link("diff", "0")
	}
	s.page(w, r, "versions.html", "Versions", "versions", map[string]any{
		"Hosts": hosts, "Sections": out, "Groups": groups, "Group": group, "Tag": tag, "Tags": s.tagNames(ctx),
		"OnlyDiff": onlyDiff, "DiffHref": diffHref, "Prefs": "versions",
	})
}

// --- alerts ----------------------------------------------------------------------

type spanView struct {
	X, W  float64 // percent of the track
	Y, H  int
	Class string
	Title string
}

type laneView struct {
	ID, Name string
	Spans    []spanView
	Marks    []markView
}

type markView struct {
	X     float64
	Class string
	Title string
}

const timelineDays = 14

func pct(t, start time.Time) float64 {
	p := float64(t.Sub(start)) / float64(timelineDays*24*time.Hour) * 100
	if p < 0 {
		return 0
	}
	if p > 100 {
		return 100
	}
	return p
}

// alertSpans turns alerts into bars on a 14-day track; overlapping ones are
// drawn as two thinner rows.
func alertSpans(list []store.Alert, start, now time.Time, keep func(store.Alert) bool) []spanView {
	var spans []spanView
	for _, a := range list {
		if !keep(a) {
			continue
		}
		end := now
		if a.ClosedAt != nil {
			end = *a.ClosedAt
		}
		if end.Before(start) {
			continue
		}
		x := pct(a.OpenedAt, start)
		w := pct(end, start) - x
		if w < 0.6 {
			w = 0.6
		}
		cls := status.Level(a.Level).String()
		state := "open"
		if a.ClosedAt != nil {
			state = "closed " + a.ClosedAt.UTC().Format("2 Jan 15:04")
		} else if alerts.Silenced(a, now) {
			cls, state = "acked", "acknowledged"
		}
		spans = append(spans, spanView{X: x, W: w, Class: cls,
			Title: fmt.Sprintf("%s (%s, opened %s)", a.Title, state, a.OpenedAt.UTC().Format("2 Jan 15:04"))})
	}
	if len(spans) > 1 {
		for i := range spans {
			spans[i].Y, spans[i].H = 3+(i%2)*11, 9
		}
	} else if len(spans) == 1 {
		spans[0].Y, spans[0].H = 6, 14
	}
	return spans
}

type alertCell struct {
	Text, Class, Title string
	ID                 int64
	On                 bool
}

type alertMatrixRow struct {
	Name, Count string
	Active      int
	Cells       []alertCell
}

func (s *Server) alertsPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	tag, showAcked, view := q.Get("tag"), q.Get("acked") == "1", q.Get("view")
	now := s.now()
	start := now.Add(-timelineDays * 24 * time.Hour)
	rows, err := s.rowsFor(ctx, tag)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	list, err := s.store.ListAlerts(ctx, store.AlertFilter{ClosedSince: start, Limit: 2000})
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	byHost := map[string][]store.Alert{}
	for _, a := range list {
		byHost[a.HostID] = append(byHost[a.HostID], a)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		return strings.ToLower(rows[i].Host.DisplayName()) < strings.ToLower(rows[j].Host.DisplayName())
	})

	// Hosts with alerts in the period, worst first, are the lanes and columns.
	var hosts []hostRow
	for _, row := range rows {
		if len(byHost[row.Host.ID]) > 0 {
			hosts = append(hosts, row)
		}
	}
	lanes := make([]laneView, 0, len(hosts))
	for _, row := range hosts {
		spans := alertSpans(byHost[row.Host.ID], start, now, func(a store.Alert) bool {
			return showAcked || a.ClosedAt != nil || !alerts.Silenced(a, now)
		})
		if len(spans) == 0 {
			continue
		}
		lanes = append(lanes, laneView{ID: row.Host.ID, Name: row.Host.DisplayName(), Spans: spans})
	}

	rowsByKey := map[string]*alertMatrixRow{}
	var order []string
	var colHosts []hostRow
	for _, row := range hosts {
		has := false
		for _, a := range byHost[row.Host.ID] {
			if a.ClosedAt == nil && (showAcked || !alerts.Silenced(a, now)) {
				has = true
			}
		}
		if has {
			colHosts = append(colHosts, row)
		}
	}
	for ci, row := range colHosts {
		for _, a := range byHost[row.Host.ID] {
			if a.ClosedAt != nil {
				continue
			}
			silenced := alerts.Silenced(a, now)
			if silenced && !showAcked {
				continue
			}
			k := alertGroupKey(a.Key)
			mr := rowsByKey[k]
			if mr == nil {
				mr = &alertMatrixRow{Name: alertGroupName(a), Cells: make([]alertCell, len(colHosts))}
				rowsByKey[k] = mr
				order = append(order, k)
			}
			cell := alertCell{ID: a.ID, Text: status.Age(now.Sub(a.OpenedAt)), On: !silenced,
				Title: fmt.Sprintf("%s: %s, open %s", row.Host.DisplayName(), a.Title, status.Age(now.Sub(a.OpenedAt)))}
			switch {
			case silenced:
				cell.Class, cell.Text = "a-acked", "✓ "+cell.Text
				cell.Title += " (acknowledged)"
			case a.Level >= int(status.Crit):
				cell.Class = "a-crit"
			default:
				cell.Class = "a-warn"
			}
			if old := mr.Cells[ci]; old.ID == 0 || (old.Class == "a-acked" && cell.On) {
				mr.Cells[ci] = cell
			}
		}
	}
	matrix := make([]alertMatrixRow, 0, len(order))
	for _, k := range order {
		mr := rowsByKey[k]
		active, shown := 0, 0
		for _, c := range mr.Cells {
			if c.ID != 0 {
				shown++
			}
			if c.On {
				active++
			}
		}
		mr.Active = active
		mr.Count = plural(active, "host", "hosts")
		if shown > active {
			mr.Count += fmt.Sprintf(" · %d acknowledged", shown-active)
		}
		if active == 0 {
			mr.Count = fmt.Sprintf("%d acknowledged", shown)
		}
		matrix = append(matrix, *mr)
	}
	sort.SliceStable(matrix, func(i, j int) bool { return matrix[i].Active > matrix[j].Active })
	cols := make([]matrixHost, len(colHosts))
	for i, row := range colHosts {
		cols[i] = matrixHost{ID: row.Host.ID, Name: row.Host.DisplayName(), Sub: strings.Join(row.Host.Tags, ", ")}
	}

	// The list view: open alerts and those closed in the last week.
	var open, closed []alertListRow
	if view == "list" {
		names := map[string]store.HostSummary{}
		for _, row := range rows {
			names[row.Host.ID] = row.Host
		}
		for _, a := range list {
			h, ok := names[a.HostID]
			if !ok {
				continue
			}
			lr := alertListRow{Alert: a, Host: h}
			if a.ClosedAt == nil {
				open = append(open, lr)
			} else if a.ClosedAt.After(now.Add(-7 * 24 * time.Hour)) {
				closed = append(closed, lr)
			}
		}
		sort.SliceStable(open, func(i, j int) bool { return open[i].Alert.Level > open[j].Alert.Level })
	}
	v := func(k, val string) string {
		vs := url.Values{"tag": {tag}, "acked": {map[bool]string{true: "1", false: "0"}[showAcked]}, "view": {view}}
		vs.Set(k, val)
		return "/alerts?" + vs.Encode()
	}
	ackHref := v("acked", "1")
	if showAcked {
		ackHref = v("acked", "0")
	}
	viewHref, viewLabel := v("view", "list"), "List view"
	if view == "list" {
		viewHref, viewLabel = v("view", ""), "Matrix view"
	}
	s.page(w, r, "alerts.html", "Alerts", "alerts", map[string]any{
		"Lanes": lanes, "Matrix": matrix, "Cols": cols, "Tag": tag, "Tags": s.tagNames(ctx), "ShowAcked": showAcked,
		"AckHref": ackHref, "List": view == "list", "ViewHref": viewHref, "ViewLabel": viewLabel,
		"Open": open, "Closed": closed, "Now": now, "Prefs": "alerts",
	})
}

type alertListRow struct {
	Alert store.Alert
	Host  store.HostSummary
}

// alertGroupKey makes the same kind of alert on different hosts one row:
// keys that carry a per-host detail after the first colon are grouped by
// what comes before it, except issues and repairs, which are grouped by
// their text.
func alertGroupKey(k string) string {
	if strings.HasPrefix(k, "issue:") || strings.HasPrefix(k, "collector:") {
		return k
	}
	if i := strings.Index(k, ":"); i > 0 {
		return k[:i]
	}
	return k
}

func alertGroupName(a store.Alert) string {
	t := a.Title
	// Titles with counts or sizes in parentheses: keep the words.
	if i := strings.Index(t, " ("); i > 0 && !strings.HasPrefix(a.Key, "issue:") {
		t = t[:i]
	}
	// "3 security updates pending" on one host and "1 …" on another are
	// the same row.
	if i := strings.IndexByte(t, ' '); i > 0 && strings.Trim(t[:i], "0123456789") == "" {
		t = t[i+1:]
		if t != "" {
			t = strings.ToUpper(t[:1]) + t[1:]
		}
	}
	switch alertGroupKey(a.Key) {
	case "backup-old":
		return "Backup overdue"
	case "offline":
		return "Host offline"
	}
	return strings.TrimPrefix(t, "Home Assistant: ")
}

// --- host page ---------------------------------------------------------------------

type updateView struct {
	Name, Kind, From string
	To               verView
}

type currentView struct {
	Name, Kind, Version string
}

type weekView struct {
	Class string
	Label string // ISO week, e.g. "v48"
	Size  string // size of the week's latest backup, short form
	Title string
}

// backupMark is one recorded backup.
type backupMark struct {
	At   time.Time
	Size uint64
}

type destView struct {
	Name, What, Size, Count, Last string
	Offsite                       bool
	Weeks                         []weekView
}

// backupSummary is what all destinations share: the schedule, the next
// run and the size of the latest backup. It is shown once.
type backupSummary struct {
	What, Next, Last, Latest string
}

type diskView struct {
	Known       bool
	Free, Total string
	Fill        float64 // percent of the gauge
	Level       string
	Ticks       []string
	Note        string
	PctOnly     bool
	PctFree     float64
}

func componentKind(c report.Component) string {
	switch c.Type {
	case report.ComponentOS:
		if src := c.Extra["release_source"]; src != "" {
			return "Operating system · " + src
		}
		return "Operating system"
	case report.ComponentHACore, report.ComponentHASupervisor:
		return "Core"
	case report.ComponentHAApp:
		if strings.HasPrefix(c.Name, "local_") {
			return "Local app"
		}
		return "App"
	case report.ComponentHAUpdateEntity:
		if p := c.Extra["platform"]; p == "hacs" {
			return "HACS"
		} else if p != "" {
			return strings.ToUpper(p[:1]) + p[1:]
		}
		return "Update entity"
	case report.ComponentContainer:
		return "Container"
	case report.ComponentKernel:
		return "Kernel"
	case report.ComponentContainerEngine:
		return "Container engine"
	}
	return c.Type
}

// weeks builds the backup squares for the last 10 weeks (Monday to
// Sunday, this week last). A week before the first recorded event is
// unknown; a week without a backup is missed only where automatic backups
// are expected.
func weeks(marks []backupMark, firstEvent, now time.Time, expected bool) []weekView {
	const n = 10
	wd := (int(now.Weekday()) + 6) % 7 // Monday = 0
	thisMonday := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, -wd)
	out := make([]weekView, n)
	for i := 0; i < n; i++ {
		from := thisMonday.AddDate(0, 0, -7*(n-1-i))
		to := from.AddDate(0, 0, 7)
		count := 0
		var latest backupMark
		for _, m := range marks {
			if !m.At.Before(from) && m.At.Before(to) {
				count++
				if !m.At.Before(latest.At) {
					latest = m
				}
			}
		}
		_, week := from.ISOWeek()
		wv := weekView{Label: "v" + strconv.Itoa(week)}
		switch {
		case count > 0:
			wv.Class, wv.Title = "ok", fmt.Sprintf("Week %d: %s", week, plural(count, "backup", "backups"))
			if latest.Size > 0 {
				wv.Size = fmtShortBytes(latest.Size)
				wv.Title += ", latest " + fmtBytes(latest.Size)
			}
		case firstEvent.IsZero() || to.Before(firstEvent) || !expected || to.After(now):
			wv.Class, wv.Title = "none", fmt.Sprintf("Week %d: no backup recorded", week)
		default:
			wv.Class, wv.Title = "miss", fmt.Sprintf("Week %d: no backup", week)
		}
		out[i] = wv
	}
	return out
}

// securityWaiting reports whether pending security updates are waiting
// for unattended-upgrades rather than stuck.
func securityWaiting(row hostRow) bool {
	for _, c := range row.Status.Checks {
		if c.Key == "security-updates" {
			return c.Level < status.Warn
		}
	}
	return false
}

// fmtShortBytes formats a size to fit in a week square: "850M", "2.1G",
// "14G".
func fmtShortBytes(b uint64) string {
	switch {
	case b >= 10*1e9:
		return strconv.FormatFloat(float64(b)/1e9, 'f', 0, 64) + "G"
	case b >= 1e9:
		return strconv.FormatFloat(float64(b)/1e9, 'f', 1, 64) + "G"
	case b >= 1e6:
		return strconv.FormatFloat(float64(b)/1e6, 'f', 0, 64) + "M"
	case b > 0:
		return "<1M"
	}
	return ""
}

func (s *Server) hostPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	h, err := s.store.GetHost(ctx, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	now := s.now()
	start := now.Add(-timelineDays * 24 * time.Hour)
	row := s.evaluate(ctx, store.HostSummary{Host: h})
	rep := row.Report

	// Software: updates first, then the current versions.
	var updates []updateView
	var current []currentView
	var pkgs *report.Component
	var containers []report.Component
	if rep != nil {
		for i, c := range rep.Components {
			switch c.Type {
			case report.ComponentOSPackageSet:
				pkgs = &rep.Components[i]
				continue
			case report.ComponentContainer:
				containers = append(containers, c)
				if remote := row.RemoteDigests[c.Image]; remote != "" && c.Digest != "" && remote != c.Digest {
					tag := imageTagOf(c.Image)
					updates = append(updates, updateView{Name: c.Name, Kind: "Container", From: tag, To: verView{Same: tag + " ", Diff: "new image", Kind: "patch"}})
				}
				continue
			}
			label := strings.TrimSuffix(componentLabel(c), " Update")
			if c.UpdateAvailable && c.Latest != "" {
				updates = append(updates, updateView{Name: label, Kind: componentKind(c), From: c.Installed, To: verOf(c.Latest, c.Installed)})
			} else if c.Installed != "" {
				current = append(current, currentView{Name: label, Kind: componentKind(c), Version: c.Installed})
			}
		}
	}
	kindOrder := map[string]int{"major": 0, "minor": 1, "patch": 2}
	sort.SliceStable(updates, func(i, j int) bool { return kindOrder[updates[i].To.Kind] < kindOrder[updates[j].To.Kind] })

	// Events for backups and the timeline.
	events, _ := s.store.ListEvents(ctx, h.ID, now.Add(-80*24*time.Hour))
	var firstEvent time.Time
	if all, err := s.store.ListEvents(ctx, h.ID, time.Time{}); err == nil && len(all) > 0 {
		firstEvent = all[0].At
	}
	backupMarks := map[string][]backupMark{}
	for _, e := range events {
		if e.Kind == store.EventBackup {
			var d struct {
				Size uint64 `json:"size"`
			}
			_ = json.Unmarshal([]byte(e.Detail), &d)
			backupMarks[e.Key] = append(backupMarks[e.Key], backupMark{At: e.At, Size: d.Size})
		}
	}

	// Backups: what the destinations share once, then one block per place
	// they are kept.
	var dests []destView
	var backupSum backupSummary
	var backupTotal uint64
	if rep != nil {
		var auto *report.Backup
		for i := range rep.Backups {
			if rep.Backups[i].Type == "ha-backup" {
				auto = &rep.Backups[i]
			}
		}
		if len(rep.BackupLocations) > 0 {
			if auto != nil && auto.Schedule != nil && auto.Schedule.Recurrence != "never" {
				backupSum.What = "Automatic · " + scheduleText(auto.Schedule)
				if auto.NextAttempt != nil {
					backupSum.Next = "Next " + auto.NextAttempt.UTC().Format("Mon 2 Jan 15:04")
				}
			}
			// The newest backup is usually copied to every automatic
			// destination; show its time and size once and only call out a
			// destination that differs.
			var newest *time.Time
			var newestBytes uint64
			for _, l := range rep.BackupLocations {
				if l.Latest != nil && (newest == nil || l.Latest.After(*newest)) {
					newest, newestBytes = l.Latest, l.LatestBytes
				}
			}
			if newest != nil {
				backupSum.Last = "Last " + newest.UTC().Format("Mon 2 Jan 15:04") + " · " + since(now, *newest)
				if newestBytes > 0 {
					backupSum.Latest = fmtBytes(newestBytes)
				}
			}
			for _, l := range rep.BackupLocations {
				d := destView{Name: l.Name, Offsite: l.Offsite, Size: fmtBytes(l.TotalBytes), Count: plural(l.Count, "backup", "backups")}
				backupTotal += l.TotalBytes
				switch {
				case l.Latest == nil:
					d.Last = "No backup yet"
				case newest != nil && !l.Latest.Equal(*newest):
					d.Last = "Last " + l.Latest.UTC().Format("Mon 2 Jan 15:04") + " · " + since(now, *l.Latest)
					if l.LatestBytes > 0 && l.LatestBytes != newestBytes {
						d.Last += " · " + fmtBytes(l.LatestBytes)
					}
				}
				if !l.Automatic {
					d.What = "Manual only"
				} else if backupSum.What == "" {
					d.What = "Automatic"
				}
				d.Weeks = weeks(backupMarks["location:"+l.ID], firstEvent, now, l.Automatic)
				dests = append(dests, d)
			}
		} else {
			for _, b := range rep.Backups {
				name := b.Name
				if name == "" {
					name = b.Type
				}
				d := destView{Name: name, Offsite: b.Offsite, What: b.Location}
				if b.SizeBytes > 0 {
					d.Size = fmtBytes(b.SizeBytes)
					d.Count = "latest backup"
				}
				if b.LastSuccess != nil {
					d.Last = "Last " + b.LastSuccess.UTC().Format("Mon 2 Jan 15:04") + " · " + since(now, *b.LastSuccess)
				} else {
					d.Last = "No backup yet"
				}
				if b.Schedule != nil {
					d.What = strings.TrimPrefix(d.What+" · "+scheduleText(b.Schedule), " · ")
				}
				if b.NextAttempt != nil {
					d.Last = strings.TrimPrefix(d.Last+" · next "+b.NextAttempt.UTC().Format("Mon 2 Jan 15:04"), " · ")
				}
				d.Weeks = weeks(backupMarks["backup:"+b.Type+":"+name], firstEvent, now, true)
				dests = append(dests, d)
			}
		}
	}

	// Disk.
	disk := diskView{}
	if rep != nil {
		th := row.Thresholds
		if rep.Health.DiskTotalBytes > 0 {
			free := float64(rep.Health.DiskFreeBytes) / status.GB
			disk = diskView{Known: true, Free: fmtBytes(rep.Health.DiskFreeBytes), Total: fmtBytes(rep.Health.DiskTotalBytes), Level: "ok"}
			if g := th.DiskGaugeGB; g > 0 && free < g {
				disk.Fill = (g - free) / g * 100
			}
			switch {
			case free < th.DiskCritGB:
				disk.Level = "crit"
			case free < th.DiskWarnGB:
				disk.Level = "warn"
			}
			g := th.DiskGaugeGB
			disk.Ticks = []string{fmt.Sprintf("≥%g GB", g), fmt.Sprintf("%g", g*3/4), fmt.Sprintf("%g", g/2), fmt.Sprintf("%g", g/4), "0"}
			disk.Note = fmt.Sprintf("The bar fills as free space drops below %g GB. Warning below %g GB, critical below %g GB.", g, th.DiskWarnGB, th.DiskCritGB)
		} else if rep.Health.DiskFreePct != nil {
			disk = diskView{Known: true, PctOnly: true, PctFree: *rep.Health.DiskFreePct, Level: "ok"}
			disk.Note = "Free space in GB needs agent 0.5 or later."
		}
	}

	// Timeline lanes.
	open, _ := s.store.ListAlerts(ctx, store.AlertFilter{HostID: h.ID, ClosedSince: start, Limit: 500})
	reports := laneView{Name: "Reports"}
	if !h.CreatedAt.IsZero() {
		x := pct(h.CreatedAt, start)
		reports.Spans = append(reports.Spans, spanView{X: x, W: 100 - x, Y: 6, H: 14, Class: "up", Title: "Reporting"})
	}
	for _, sp := range alertSpans(open, start, now, func(a store.Alert) bool { return a.Key == "offline" }) {
		sp.Y, sp.H, sp.Class = 6, 14, "down"
		sp.Title = "Not reporting: " + sp.Title
		reports.Spans = append(reports.Spans, sp)
	}
	upd := laneView{Name: "Updates"}
	bk := laneView{Name: "Backups"}
	seenBackup := map[int64]bool{}
	for _, e := range events {
		if e.At.Before(start) {
			continue
		}
		var d map[string]any
		_ = json.Unmarshal([]byte(e.Detail), &d)
		name, _ := d["name"].(string)
		switch e.Kind {
		case store.EventUpdate:
			upd.Marks = append(upd.Marks, markView{X: pct(e.At, start), Class: "ev",
				Title: fmt.Sprintf("%s: %s %v → %v", e.At.UTC().Format("2 Jan 15:04"), name, d["from"], d["to"])})
		case store.EventBackup:
			minute := e.At.Unix() / 600
			if seenBackup[minute] {
				continue
			}
			seenBackup[minute] = true
			title := fmt.Sprintf("%s: backup, %s", e.At.UTC().Format("Mon 2 Jan 15:04"), name)
			if sz, ok := d["size"].(float64); ok && sz > 0 {
				title += ", " + fmtBytes(uint64(sz))
			}
			bk.Marks = append(bk.Marks, markView{X: pct(e.At, start), Class: "bk", Title: title})
		}
	}
	al := laneView{Name: "Alerts", Spans: alertSpans(open, start, now, func(a store.Alert) bool { return a.Key != "offline" })}

	// Alerts by key for the problem actions.
	byKey := map[string]store.Alert{}
	for _, a := range open {
		if a.ClosedAt == nil {
			byKey[a.Key] = a
		}
	}

	// Tiles.
	tile := func(area status.Area, label, value, sub string) tileView {
		return tileView{Label: label, Value: value, Sub: sub, Level: row.Status.Worst(area).String(), Href: "#" + string(area)}
	}
	fr := s.fleetRowOf(row, now)
	nUpd := len(updates)
	if pkgs != nil {
		nUpd += pkgs.Pending
	}
	updSub := fr.Updates.Sub
	if updSub == "" {
		updSub = "everything current"
	}
	bkSub := fr.Backup.Sub
	if len(dests) > 0 {
		bkSub = strings.TrimPrefix(bkSub+" · "+plural(len(dests), "place", "places"), " · ")
		if backupTotal > 0 {
			bkSub += " · " + fmtBytes(backupTotal)
		}
	}
	healthVal := "ok"
	if n := len(row.Status.Problems()); n > 0 {
		healthVal = plural(len(problemsIn(row.Status, status.AreaHealth)), "problem", "problems")
	}
	diskSub := ""
	if disk.Known && !disk.PctOnly {
		diskSub = disk.Free + " free"
	} else if disk.PctOnly {
		diskSub = fmt.Sprintf("disk %.0f %% free", disk.PctFree)
	}
	tiles := []tileView{
		tile(status.AreaOnline, "Online", since(now, h.LastSeen), fmt.Sprintf("reports every %s", status.Age(s.cfg.Interval))),
		tile(status.AreaUpdates, "Updates", map[bool]string{true: plural(nUpd, "available", "available"), false: "up to date"}[nUpd > 0], updSub),
		tile(status.AreaBackup, "Backup", fr.Backup.Text, bkSub),
		tile(status.AreaHealth, "Health", healthVal, diskSub),
	}

	tags := s.tagNames(ctx)
	tagOn := map[string]bool{}
	for _, t := range h.Tags {
		tagOn[t] = true
	}
	type tagOpt struct {
		Name string
		On   bool
	}
	var tagOpts []tagOpt
	for _, t := range tags {
		tagOpts = append(tagOpts, tagOpt{Name: t, On: tagOn[t]})
	}

	vulnCount := map[string]int{}
	for _, v := range row.Vulns {
		vulnCount[strings.ToUpper(v.Severity)]++
	}
	s.page(w, r, "host.html", h.DisplayName(), "fleet", map[string]any{
		"Row": row, "Host": h, "Name": h.DisplayName(), "Sub": hostSub(store.HostSummary{Host: h}, rep), "Level": row.Status.Worst("").String(),
		"Tiles": tiles, "Problems": row.Status.Problems(), "Silenced": row.Status.SilencedProblems(), "Alerts": byKey,
		"Updates": updates, "Current": current, "Packages": pkgs, "SecurityWaiting": securityWaiting(row), "Containers": containers,
		"Dests": dests, "BackupSum": backupSum, "Disk": disk, "Lanes": []laneView{reports, upd, bk, al},
		"TagOpts": tagOpts, "Vulns": vulnCount, "VulnsEnabled": s.cfg.DTrack != nil, "Now": now,
		"Issues": issuesOf(rep), "Interval": s.cfg.Interval,
	})
}

func problemsIn(h status.Host, area status.Area) []status.Check {
	var out []status.Check
	for _, c := range h.Problems() {
		if c.Area == area && c.Level >= status.Warn {
			out = append(out, c)
		}
	}
	return out
}

func issuesOf(r *report.Report) []string {
	if r == nil {
		return nil
	}
	return r.Health.Issues
}

func scheduleText(sc *report.BackupSchedule) string {
	if sc == nil {
		return ""
	}
	t := ""
	if sc.Time != "" {
		t = " " + sc.Time
	}
	switch sc.Recurrence {
	case "daily":
		return "daily" + t
	case "custom_days":
		names := map[string]string{"mon": "Monday", "tue": "Tuesday", "wed": "Wednesday", "thu": "Thursday", "fri": "Friday", "sat": "Saturday", "sun": "Sunday"}
		var days []string
		for _, d := range sc.Days {
			if n := names[strings.ToLower(d)]; n != "" {
				days = append(days, n)
			}
		}
		if len(days) == 1 {
			return "weekly, " + days[0] + t
		}
		return strings.Join(days, ", ") + t
	case "never":
		return "no schedule"
	}
	return sc.Recurrence
}

// hostEditForm saves the name and tags from the host page.
func (s *Server) hostEditForm(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	r.Body = http.MaxBytesReader(w, r.Body, maxSmallBody)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	req := api.UpdateHostRequest{}
	if _, ok := r.PostForm["name"]; ok {
		name := r.PostFormValue("name")
		req.Name = &name
	}
	if r.PostFormValue("tags_form") == "1" {
		tags := append([]string{}, r.PostForm["tag"]...)
		for _, t := range strings.Split(r.PostFormValue("new_tags"), ",") {
			if t = strings.TrimSpace(t); t != "" {
				tags = append(tags, t)
			}
		}
		req.Tags = &tags
	}
	if err := s.applyHostUpdate(r.Context(), id, req); errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	} else if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/hosts/"+id, http.StatusSeeOther)
}

// --- add a host --------------------------------------------------------------------

var tokenTTLs = []struct {
	Hours int
	Label string
}{{24, "24 hours"}, {24 * 7, "7 days"}, {1, "1 hour"}}

const haosRepoLink = "https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Fstamp%2Fhafleet"

func (s *Server) addHostPage(w http.ResponseWriter, r *http.Request) {
	s.page(w, r, "add.html", "Add a host", "fleet", map[string]any{"Tags": s.tagNames(r.Context()), "TTLs": tokenTTLs, "Step": 1, "Narrow": true})
}

func (s *Server) addHostForm(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxSmallBody)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	tags := append([]string{}, r.PostForm["tag"]...)
	for _, t := range strings.Split(r.PostFormValue("new_tags"), ",") {
		if t = strings.TrimSpace(t); t != "" {
			tags = append(tags, t)
		}
	}
	hours, _ := strconv.Atoi(r.PostFormValue("ttl_hours"))
	ok := false
	for _, t := range tokenTTLs {
		ok = ok || t.Hours == hours
	}
	if !ok {
		hours = 24
	}
	name := strings.TrimSpace(r.PostFormValue("name"))
	resp, err := s.issueToken(r, api.CreateTokenRequest{Name: name, Tags: tags, TTLHours: hours})
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	docker, _ := s.composeFile("docker", name, resp.Link)
	podman, _ := s.composeFile("podman", name, resp.Link)
	w.Header().Set("Cache-Control", "no-store")
	shown := name
	if shown == "" {
		shown = "the new host"
	}
	s.page(w, r, "add_link.html", "Add a host", "fleet", map[string]any{
		"Step": 2, "Narrow": true, "Name": shown, "Link": resp.Link, "Expires": resp.ExpiresAt, "TokenID": resp.ID,
		"Docker": docker, "Podman": podman, "RepoLink": haosRepoLink,
		"Curl":       "curl -fsSL " + resp.Link + "/compose.yml -o docker-compose.yml",
		"CurlPodman": "curl -fsSL '" + resp.Link + "/compose.yml?runtime=podman' -o compose.yml",
	})
}

// addHostDonePage is where the onboarding page goes once the token is used.
func (s *Server) addHostDonePage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	hash, err := hex.DecodeString(r.PathValue("tid"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	tok, err := s.store.GetEnrollToken(ctx, hash)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	data := map[string]any{"Step": 3, "Token": tok, "Narrow": true}
	if tok.HostID != "" {
		if h, err := s.store.GetHost(ctx, tok.HostID); err == nil {
			row := s.evaluate(ctx, store.HostSummary{Host: h})
			data["Host"], data["Row"] = h, row
			sw, bk := 0, "none found"
			if row.Report != nil {
				sw = len(row.Report.Components)
				if n := len(row.Report.BackupLocations); n > 0 {
					bk = plural(n, "place", "places")
				} else if n := len(row.Report.Backups); n > 0 {
					bk = plural(n, "source", "sources")
				}
			}
			data["Software"], data["Backups"] = sw, bk
			data["Problems"] = len(row.Status.Problems())
		}
	}
	s.page(w, r, "add_done.html", "Add a host", "fleet", data)
}

// --- settings ------------------------------------------------------------------------

func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tags, err := s.tagViews(ctx)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	type tagSettings struct {
		tagView
		Overrides string
	}
	list := make([]tagSettings, 0, len(tags))
	for _, t := range tags {
		b, _ := s.store.TagSettings(ctx, t.ID)
		o := string(b)
		if o == "" {
			o = "{}"
		}
		list = append(list, tagSettings{tagView: t, Overrides: o})
	}
	toks, _ := s.store.ListEnrollTokens(ctx, s.now())
	users, _ := s.store.ListUsers(ctx)
	defaults, _ := json.MarshalIndent(status.Defaults, "", "  ")
	s.page(w, r, "settings.html", "Settings", "settings", map[string]any{
		"TagList": list, "Tokens": toks, "Defaults": string(defaults), "Error": r.URL.Query().Get("e"),
		"Users": users, "Passkeys": s.PasskeysEnabled(), "TokenLogin": !s.cfg.DisableTokenLogin,
	})
}

func (s *Server) tagForm(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	r.Body = http.MaxBytesReader(w, r.Body, maxSmallBody)
	back := func(msg string) {
		target := "/settings"
		if msg != "" {
			target += "?e=" + url.QueryEscape(msg)
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
	}
	if r.PathValue("id") == "" {
		name := strings.TrimSpace(r.PostFormValue("name"))
		if name == "" {
			back("Enter a name for the tag.")
			return
		}
		if _, err := s.store.CreateTag(ctx, name, s.now()); errors.Is(err, store.ErrConflict) {
			back("A tag with that name already exists.")
			return
		} else if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		back("")
		return
	}
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	switch r.PathValue("action") {
	case "rename":
		name := strings.TrimSpace(r.PostFormValue("name"))
		if name == "" {
			back("Enter a name for the tag.")
			return
		}
		if err := s.store.RenameTag(ctx, id, name); errors.Is(err, store.ErrConflict) {
			back("A tag with that name already exists.")
			return
		} else if err != nil {
			http.NotFound(w, r)
			return
		}
	case "delete":
		if err := s.store.DeleteTag(ctx, id); err != nil {
			http.NotFound(w, r)
			return
		}
	case "settings":
		b := []byte(strings.TrimSpace(r.PostFormValue("settings")))
		if len(b) == 0 {
			b = []byte("{}")
		}
		if _, err := status.Merge(b); err != nil {
			back(err.Error())
			return
		}
		if err := s.store.SetTagSettings(ctx, id, b, s.now()); err != nil {
			http.NotFound(w, r)
			return
		}
		go s.SyncAll(context.WithoutCancel(ctx)) //nolint:gosec // G118: thresholds changed
	default:
		http.NotFound(w, r)
		return
	}
	back("")
}

func (s *Server) tokenDeleteForm(w http.ResponseWriter, r *http.Request) {
	hash, err := hex.DecodeString(r.PathValue("tid"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := s.store.DeleteEnrollToken(r.Context(), hash); err != nil && !errors.Is(err, store.ErrNotFound) {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}
