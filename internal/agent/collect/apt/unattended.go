package apt

import (
	"bufio"
	"io"
	"strings"
	"time"
)

// lastRun summarises the newest run in unattended-upgrades.log.
type lastRun struct {
	Start    time.Time
	Result   string // ok, error, unknown
	Upgraded int
}

const logTimeLayout = "2006-01-02 15:04:05"

// parseUnattendedLog finds the last run in an unattended-upgrades.log.
// Lines look like:
//
//	2026-11-29 06:12:03,123 INFO Starting unattended upgrades script
//	2026-11-29 06:12:40,456 INFO Packages that will be upgraded: libssl3 openssl
//	2026-11-29 06:13:10,789 INFO All upgrades installed
//
// Times are in the host's local zone, given as loc.
func parseUnattendedLog(r io.Reader, loc *time.Location) (*lastRun, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	var run *lastRun
	for sc.Scan() {
		line := sc.Text()
		if len(line) < 24 {
			continue
		}
		ts, err := time.ParseInLocation(logTimeLayout, line[:19], loc)
		if err != nil {
			continue
		}
		msg := line[19:]
		if i := strings.IndexByte(msg, ' '); i >= 0 {
			msg = msg[i+1:] // drop ",123"
		}
		level, text, _ := strings.Cut(msg, " ")

		if strings.HasPrefix(text, "Starting unattended upgrades script") {
			run = &lastRun{Start: ts.UTC(), Result: "unknown"}
			continue
		}
		if run == nil {
			continue
		}
		switch {
		case level == "ERROR" || level == "CRITICAL":
			run.Result = "error"
		case strings.HasPrefix(text, "Packages that will be upgraded:"):
			run.Upgraded = len(strings.Fields(strings.TrimPrefix(text, "Packages that will be upgraded:")))
		case strings.HasPrefix(text, "All upgrades installed"),
			strings.HasPrefix(text, "No packages found that can be upgraded unattended"):
			if run.Result != "error" {
				run.Result = "ok"
			}
		}
	}
	return run, sc.Err()
}
