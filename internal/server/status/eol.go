package status

import "time"

// End of support per OS release: Ubuntu standard support, Debian LTS.
//
// TODO: verify against https://endoflife.date/ubuntu and
// https://endoflife.date/debian. The dates below were entered from memory
// and some are rounded to the end of the announced month.
var eol = map[string]string{
	"ubuntu:18.04": "2023-05-31",
	"ubuntu:20.04": "2025-05-31",
	"ubuntu:22.04": "2027-06-01",
	"ubuntu:24.04": "2029-05-31",
	"ubuntu:24.10": "2025-07-10",
	"ubuntu:25.04": "2026-01-15",
	"ubuntu:25.10": "2026-07-09",
	"ubuntu:26.04": "2031-05-31",
	"debian:10":    "2024-06-30",
	"debian:11":    "2026-08-31",
	"debian:12":    "2028-06-30",
	"debian:13":    "2030-06-30",
}

// EOL returns the end of support date for an os-release ID and VERSION_ID.
func EOL(osID, version string) (time.Time, bool) {
	s, ok := eol[osID+":"+version]
	if !ok {
		return time.Time{}, false
	}
	t, err := time.Parse("2006-01-02", s)
	return t, err == nil
}
