package status

import (
	"strings"

	"github.com/stamp/hafleet/internal/report"
)

// osForks are unofficial Home Assistant OS builds whose releases are
// published on GitHub instead of in the official version feed. They
// update over SSH (rauc install), so the official latest version does not
// apply to them.
var osForks = []struct {
	prefixes []string // board IDs
	repo     string
}{
	{[]string{"rockpi-", "rock-"}, "citruz/haos-rockpi"},
}

// OSForkRepos lists the repositories of the known unofficial builds.
func OSForkRepos() []string {
	out := make([]string, 0, len(osForks))
	for _, f := range osForks {
		out = append(out, f.repo)
	}
	return out
}

// OSForkRepo returns the repository that publishes an unofficial build
// for board, or "".
func OSForkRepo(board string) string {
	for _, f := range osForks {
		for _, p := range f.prefixes {
			if strings.HasPrefix(board, p) {
				return f.repo
			}
		}
	}
	return ""
}

// AdjustOS corrects the latest Home Assistant OS version for hosts on a
// board the official feed does not know. A known unofficial build is
// compared with its own latest release; an unknown one is not compared at
// all, since no official update can be installed on it.
func AdjustOS(r *report.Report, rel Releases) {
	if r == nil || len(rel.OSBoards) == 0 {
		return
	}
	for i := range r.Components {
		c := &r.Components[i]
		board := c.Extra["board"]
		if c.Type != report.ComponentOS || c.Name != "haos" || board == "" || rel.OSBoards[board] != "" {
			continue
		}
		c.Extra["supervisor_latest"] = c.Latest
		latest := ""
		if repo := OSForkRepo(board); repo != "" {
			c.Extra["release_source"] = "github.com/" + repo
			latest = rel.ForkOS[repo]
		} else {
			c.Extra["release_source"] = "unofficial build"
		}
		if latest == "" {
			latest = c.Installed
		}
		c.Latest = latest
		c.UpdateAvailable = CompareDotted(c.Installed, latest) < 0
	}
}
