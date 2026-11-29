package report

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestExampleReportIsValid(t *testing.T) {
	raw, err := os.ReadFile("testdata/linux.json")
	if err != nil {
		t.Fatal(err)
	}
	var r Report
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	if err := r.Validate(); err != nil {
		t.Fatalf("example report invalid: %v", err)
	}
	if r.RebootRequired == nil || !r.RebootRequired.Required {
		t.Fatal("reboot_required not parsed")
	}
	if got := r.Components[0].PendingSecurity; got != 3 {
		t.Fatalf("pending_security = %d, want 3", got)
	}
}

func TestValidateRejects(t *testing.T) {
	ok := Report{Schema: 1, Agent: Agent{Kind: KindLinux}, Host: Host{Hostname: "h"}, CollectedAt: time.Now()}
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid report rejected: %v", err)
	}
	cases := map[string]func(*Report){
		"schema":    func(r *Report) { r.Schema = SchemaVersion + 1 },
		"kind":      func(r *Report) { r.Agent.Kind = "windows" },
		"hostname":  func(r *Report) { r.Host.Hostname = "" },
		"time":      func(r *Report) { r.CollectedAt = time.Time{} },
		"component": func(r *Report) { r.Components = []Component{{Type: ComponentContainer}} },
	}
	for name, mutate := range cases {
		r := ok
		mutate(&r)
		if r.Validate() == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}
