package status

import (
	"testing"

	"github.com/stamp/hafleet/internal/report"
)

func TestAdjustOS(t *testing.T) {
	rel := Releases{
		OSBoards: map[string]string{"rpi4-64": "18.5", "generic-aarch64": "18.5"},
		ForkOS:   map[string]string{"citruz/haos-rockpi": "18.0"},
	}
	os := func(board, installed string) report.Component {
		return report.Component{Type: report.ComponentOS, Name: "haos", Installed: installed, Latest: "18.5",
			UpdateAvailable: installed != "18.5", Extra: map[string]string{"board": board}}
	}
	cases := []struct {
		name          string
		c             report.Component
		latest        string
		update        bool
		releaseSource string
	}{
		{"official board keeps the Supervisor's answer", os("rpi4-64", "18.0"), "18.5", true, ""},
		{"rockpi on the fork's latest", os("rockpi-4b", "18.0"), "18.0", false, "github.com/citruz/haos-rockpi"},
		{"rockpi behind the fork", os("rock-4se", "16.2"), "18.0", true, "github.com/citruz/haos-rockpi"},
		{"unknown fork is not compared", os("my-board", "17.1"), "17.1", false, "unofficial build"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := &report.Report{Components: []report.Component{tc.c}}
			AdjustOS(r, rel)
			c := r.Components[0]
			if c.Latest != tc.latest || c.UpdateAvailable != tc.update || c.Extra["release_source"] != tc.releaseSource {
				t.Errorf("got latest %q update %v source %q", c.Latest, c.UpdateAvailable, c.Extra["release_source"])
			}
		})
	}

	// Without the feed (not fetched yet) nothing changes.
	r := &report.Report{Components: []report.Component{os("rockpi-4b", "18.0")}}
	AdjustOS(r, Releases{})
	if r.Components[0].Latest != "18.5" {
		t.Error("changed without a feed")
	}
}
