package config

import (
	"fmt"
	"strings"
	"testing"
)

func TestLeaselessTargetsAndLeaseResource(t *testing.T) {
	yes := &GuardPolicy{RequireLease: true}
	c := &Config{Version: 1, Targets: map[string]TargetConfig{"open": {BaseURL: "https://a.example"}, "also": {BaseURL: "https://a.example", Guards: &GuardPolicy{RequireEpoch: true}},
		"leased": {BaseURL: "https://a.example", Guards: yes}, "promoted": {BaseURL: "https://a.example"}},
		Shadow: &ShadowConfig{Apps: map[string]ShadowApp{"x": {API: []ShadowAPI{{Target: "promoted", Exclusive: true}}}}}}
	if got := fmt.Sprint(c.LeaselessTargets()); got != "[also open]" {
		t.Errorf("%s", got)
	}
	c.Guards = yes
	if got := c.LeaselessTargets(); len(got) != 0 {
		t.Errorf("%v", got)
	}
	bad := &GuardPolicy{LeaseResource: "customer"}
	for name, c := range map[string]*Config{
		"global": {Version: 1, Guards: bad, Targets: map[string]TargetConfig{"a": {BaseURL: "https://a.example"}}},
		"target": {Version: 1, Targets: map[string]TargetConfig{"a": {BaseURL: "https://a.example", Guards: bad}}},
		"action": {Version: 1, Actions: map[string]Action{"a": {Command: "true", Guards: bad}}},
	} {
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "lease_resource") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
