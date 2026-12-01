package apt

import (
	"bufio"
	"bytes"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Unit and drop-in directories in systemd's order of precedence. A unit
// file in an earlier directory replaces the later ones; drop-ins from all
// of them apply, sorted by file name.
var unitDirs = []string{"/etc/systemd/system", "/run/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system"}

const timerStampDir = "/var/lib/systemd/timers"

// timerInfo is what a systemd timer unit says about when it runs.
type timerInfo struct {
	Calendars   []string      // OnCalendar= values
	RandomDelay time.Duration // RandomizedDelaySec=
	LastTrigger *time.Time    // from the Persistent= stamp file
}

// readTimer reads a timer unit and its drop-ins from the host.
func (c Collector) readTimer(unit string) (timerInfo, bool) {
	var files []string
	for _, d := range unitDirs {
		p := path.Join(d, unit)
		if t, err := c.FS.LinkTarget(p); err == nil && t == "/dev/null" {
			return timerInfo{}, false // masked
		}
		if c.FS.Exists(p) {
			files = append(files, p)
			break
		}
	}
	if len(files) == 0 {
		return timerInfo{}, false
	}
	dropins := map[string]string{} // name → path; earlier directories win
	for _, d := range unitDirs {
		entries, err := c.FS.ReadDir(path.Join(d, unit+".d"))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".conf") {
				continue
			}
			if _, seen := dropins[e.Name()]; !seen {
				dropins[e.Name()] = path.Join(d, unit+".d", e.Name())
			}
		}
	}
	names := make([]string, 0, len(dropins))
	for n := range dropins {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		files = append(files, dropins[n])
	}

	var t timerInfo
	for _, f := range files {
		b, err := c.FS.ReadFile(f)
		if err != nil {
			continue
		}
		parseTimerUnit(b, &t)
	}
	if fi, err := c.FS.Stat(path.Join(timerStampDir, "stamp-"+unit)); err == nil {
		mt := fi.ModTime().UTC()
		t.LastTrigger = &mt
	}
	return t, true
}

// parseTimerUnit applies the [Timer] settings of one unit file or drop-in.
// An empty OnCalendar= clears the earlier values, as in systemd.
func parseTimerUnit(b []byte, t *timerInfo) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	section := ""
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.Trim(line, "[]")
			continue
		}
		if section != "Timer" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "OnCalendar":
			if v == "" {
				t.Calendars = nil
			} else {
				t.Calendars = append(t.Calendars, v)
			}
		case "RandomizedDelaySec":
			if d, ok := parseTimespan(v); ok {
				t.RandomDelay = d
			}
		}
	}
}

// parseTimespan parses a systemd time span such as "60m", "1h 30min" or
// "3600" (seconds).
func parseTimespan(s string) (time.Duration, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	if n, err := strconv.ParseFloat(s, 64); err == nil {
		return time.Duration(n * float64(time.Second)), true
	}
	units := map[string]time.Duration{
		"us": time.Microsecond, "usec": time.Microsecond,
		"ms": time.Millisecond, "msec": time.Millisecond,
		"s": time.Second, "sec": time.Second, "second": time.Second, "seconds": time.Second,
		"m": time.Minute, "min": time.Minute, "minute": time.Minute, "minutes": time.Minute,
		"h": time.Hour, "hr": time.Hour, "hour": time.Hour, "hours": time.Hour,
		"d": 24 * time.Hour, "day": 24 * time.Hour, "days": 24 * time.Hour,
		"w": 7 * 24 * time.Hour, "week": 7 * 24 * time.Hour, "weeks": 7 * 24 * time.Hour,
	}
	var total time.Duration
	rest := strings.ReplaceAll(s, " ", "")
	for rest != "" {
		i := 0
		for i < len(rest) && (rest[i] >= '0' && rest[i] <= '9' || rest[i] == '.') {
			i++
		}
		j := i
		for j < len(rest) && (rest[j] < '0' || rest[j] > '9') && rest[j] != '.' {
			j++
		}
		n, err := strconv.ParseFloat(rest[:i], 64)
		u, ok := units[rest[i:j]]
		if err != nil || !ok {
			return 0, false
		}
		total += time.Duration(n * float64(u))
		rest = rest[j:]
	}
	return total, true
}

// calendar is a parsed OnCalendar= expression. Only expressions that
// repeat every day or on given weekdays are supported, which covers the
// apt timers and the usual overrides ("*-*-* 6:00", "Mon..Fri 04:30",
// "daily").
type calendar struct {
	weekdays [7]bool // Sunday = 0
	hours    []int
	minutes  []int
	seconds  []int
}

var weekdayNames = map[string]int{"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6}

func parseCalendar(expr string) (calendar, bool) {
	expr = strings.TrimSpace(expr)
	switch strings.ToLower(expr) {
	case "daily":
		expr = "*-*-* 00:00:00"
	case "weekly":
		expr = "Mon *-*-* 00:00:00"
	case "hourly":
		expr = "*-*-* *:00:00"
	}
	var cal calendar
	fields := strings.Fields(expr)
	// A trailing time zone ("UTC", "Europe/Stockholm") is not supported.
	if len(fields) == 0 || len(fields) > 3 {
		return cal, false
	}
	allDays := true
	if f := fields[0]; f != "" && (f[0] < '0' || f[0] > '9') && f[0] != '*' {
		allDays = false
		for _, part := range strings.Split(f, ",") {
			lo, hi, isRange := strings.Cut(part, "..")
			a, ok1 := weekdayNames[strings.ToLower(lo[:min(3, len(lo))])]
			if !ok1 {
				return cal, false
			}
			b := a
			if isRange {
				var ok2 bool
				if b, ok2 = weekdayNames[strings.ToLower(hi[:min(3, len(hi))])]; !ok2 {
					return cal, false
				}
			}
			for d := a; ; d = (d + 1) % 7 {
				cal.weekdays[d] = true
				if d == b {
					break
				}
			}
		}
		fields = fields[1:]
	}
	if allDays {
		for i := range cal.weekdays {
			cal.weekdays[i] = true
		}
	}
	timePart := "00:00:00"
	for _, f := range fields {
		switch {
		case strings.Contains(f, ":"):
			timePart = f
		case f == "*-*-*" || f == "*-*":
		default:
			return cal, false // specific dates are not supported
		}
	}
	parts := strings.Split(timePart, ":")
	if len(parts) == 2 {
		parts = append(parts, "00")
	}
	if len(parts) != 3 {
		return cal, false
	}
	var ok bool
	if cal.hours, ok = parseCalField(parts[0], 23); !ok {
		return cal, false
	}
	if cal.minutes, ok = parseCalField(parts[1], 59); !ok {
		return cal, false
	}
	if cal.seconds, ok = parseCalField(strings.SplitN(parts[2], ".", 2)[0], 59); !ok {
		return cal, false
	}
	return cal, true
}

// parseCalField parses one time component: "*", "6", "6,18", "0..5" or
// "0/15", returning the sorted values.
func parseCalField(s string, limit int) ([]int, bool) {
	set := map[int]bool{}
	for _, part := range strings.Split(s, ",") {
		start, step := part, ""
		if i := strings.IndexByte(part, '/'); i >= 0 {
			start, step = part[:i], part[i+1:]
		}
		lo, hi := 0, limit
		switch {
		case start == "*":
		case strings.Contains(start, ".."):
			a, b, _ := strings.Cut(start, "..")
			var e1, e2 error
			lo, e1 = strconv.Atoi(a)
			hi, e2 = strconv.Atoi(b)
			if e1 != nil || e2 != nil {
				return nil, false
			}
		default:
			n, err := strconv.Atoi(start)
			if err != nil {
				return nil, false
			}
			lo = n
			if step == "" {
				hi = n
			}
		}
		inc := 1
		if step != "" {
			n, err := strconv.Atoi(step)
			if err != nil || n <= 0 {
				return nil, false
			}
			inc = n
		}
		if lo < 0 || hi > limit || lo > hi {
			return nil, false
		}
		for v := lo; v <= hi; v += inc {
			set[v] = true
		}
	}
	out := make([]int, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	sort.Ints(out)
	return out, len(out) > 0
}

// next returns the first time after t that matches, in t's location.
func (cal calendar) next(t time.Time) (time.Time, bool) {
	day := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, t.Location())
	for i := 0; i < 8; i++ {
		d := day.AddDate(0, 0, i)
		if !cal.weekdays[d.Weekday()] {
			continue
		}
		for _, h := range cal.hours {
			for _, m := range cal.minutes {
				for _, s := range cal.seconds {
					c := time.Date(d.Year(), d.Month(), d.Day(), h, m, s, 0, t.Location())
					if c.After(t) {
						return c, true
					}
				}
			}
		}
	}
	return time.Time{}, false
}

// nextRun returns the earliest next start of any of the expressions,
// before the random delay.
func nextRun(exprs []string, now time.Time) (time.Time, bool) {
	var best time.Time
	for _, e := range exprs {
		cal, ok := parseCalendar(e)
		if !ok {
			continue
		}
		if n, ok := cal.next(now); ok && (best.IsZero() || n.Before(best)) {
			best = n
		}
	}
	return best, !best.IsZero()
}
