package config

import (
	"strings"
	"testing"
	"time"
)

const timeoutsV1 = "version: 1\ntargets:\n  bank:\n    base_url: http://127.0.0.1:1\n"

func TestTimeoutsOfATarget(t *testing.T) {
	for _, c := range []struct {
		lines                     string
		attempt, heartbeat, total time.Duration
	}{
		{"", 30 * time.Second, 0, 0}, // as before there were three of them
		{"timeout: 40s", 40 * time.Second, 0, 0},
		{"attempt_timeout: 40s", 40 * time.Second, 0, 0},
		{"attempt_timeout: 40s\ntimeout: 0m40s", 40 * time.Second, 0, 0},
		{"attempt_timeout: 40s\nheartbeat_timeout: 39s\ntotal_deadline: 40s", 40 * time.Second, 39 * time.Second, 40 * time.Second},
		{"heartbeat_timeout: 1s\ntotal_deadline: 24h", 30 * time.Second, time.Second, 24 * time.Hour},
	} {
		text := timeoutsV1
		for _, line := range strings.Fields(strings.ReplaceAll(c.lines, ": ", ":")) {
			text += "    " + strings.Replace(line, ":", ": ", 1) + "\n"
		}
		cfg, err := loadText(t, text)
		if err != nil {
			t.Errorf("%q: %v", c.lines, err)
			continue
		}
		bank := cfg.Targets["bank"]
		attempt := bank.TimeoutDuration()
		if attempt != c.attempt || bank.Heartbeat() != c.heartbeat || bank.Total() != c.total {
			t.Errorf("%q: %s, %s, %s", c.lines, attempt, bank.Heartbeat(), bank.Total())
		}
	}
}

func TestTimeoutsThatContradictAreRefused(t *testing.T) {
	for lines, says := range map[string]string{
		"attempt_timeout: 40s,timeout: 30s":            "differ",
		"attempt_timeout: soon":                        "invalid attempt_timeout",
		"attempt_timeout: 0s":                          "attempt_timeout must be positive",
		"attempt_timeout: 10m1s":                       "over the limit",
		"heartbeat_timeout: 999ms":                     "under the minimum",
		"heartbeat_timeout: -5s":                       "heartbeat_timeout must be positive",
		"heartbeat_timeout: often":                     "invalid heartbeat_timeout",
		"heartbeat_timeout: 60s":                       "shorter than the attempt timeout",
		"attempt_timeout: 10s,heartbeat_timeout: 10s":  "shorter than the attempt timeout",
		"total_deadline: 29s":                          "must not be shorter than the attempt timeout",
		"total_deadline: later":                        "invalid total_deadline",
		"total_deadline: 0s":                           "total_deadline must be positive",
		"attempt_timeout: 60s,total_deadline: 59999ms": "must not be shorter than the attempt timeout",
	} {
		for kind, head := range map[string]string{
			"target": timeoutsV1,
			"action": "version: 1\nactions:\n  act:\n    command: \"true\"\n",
			"v2":     "version: 2\nproject: p\nagents: { a: { targets: [crm] } }\ntargets:\n  crm:\n    designate: { http: { url: \"https://crm.example.com\" } }\n    allow: [\"POST /x\"]\n    require_approval: false\n    policy: { default: allow }\n",
		} {
			if kind == "action" && says == "over the limit" {
				continue // only a call to a target has one
			}
			if _, err := loadText(t, head+"    "+strings.ReplaceAll(lines, ",", "\n    ")+"\n"); err == nil || !strings.Contains(err.Error(), says) {
				t.Errorf("%s with %q: %v", kind, lines, err)
			}
		}
	}
}

// A version 2 file has the same three keys, and its default for the old one does not
// contradict the new one.
func TestTimeoutsInVersion2(t *testing.T) {
	const head = "version: 2\nproject: p\nagents: { a: { targets: [crm] } }\ntargets:\n  crm:\n    designate: { http: { url: \"https://crm.example.com\" } }\n    allow: [\"POST /x\"]\n    require_approval: false\n    policy: { default: allow }\n"
	cfg, err := loadText(t, head+"    attempt_timeout: 45s\n    heartbeat_timeout: 5s\n    total_deadline: 1h\n")
	if err != nil {
		t.Fatal(err)
	}
	crm := cfg.Targets["crm"]
	if d := crm.TimeoutDuration(); d != 45*time.Second || crm.Heartbeat() != 5*time.Second || crm.Total() != time.Hour {
		t.Errorf("%s, %s, %s", d, crm.Heartbeat(), crm.Total())
	}
	if cfg, err = loadText(t, head); err != nil || cfg.Targets["crm"].Timeout != "30s" {
		t.Errorf("without a timeout: %q, %v", cfg.Targets["crm"].Timeout, err)
	}
}
