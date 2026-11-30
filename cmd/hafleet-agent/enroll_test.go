package main

import (
	"testing"

	"github.com/stamp/hafleet/internal/agent"
)

func TestApplyEnroll(t *testing.T) {
	var c agent.Config
	if err := applyEnroll(&c, "https://agents.example.se/e/tok123", "", ""); err != nil || c.Server != "https://agents.example.se" || c.EnrollToken != "tok123" {
		t.Fatalf("link: %+v %v", c, err)
	}
	c = agent.Config{}
	if err := applyEnroll(&c, "https://agents.example.se/e/tok123", "https://other.example.se", ""); err != nil || c.Server != "https://other.example.se" || c.EnrollToken != "tok123" {
		t.Fatalf("server override: %+v %v", c, err)
	}
	c = agent.Config{}
	if err := applyEnroll(&c, "", "https://s", "t"); err != nil || c.Server != "https://s" || c.EnrollToken != "t" {
		t.Fatalf("separate: %+v %v", c, err)
	}
	if err := applyEnroll(&c, "not a link", "", ""); err == nil {
		t.Fatal("bad link accepted")
	}
}
