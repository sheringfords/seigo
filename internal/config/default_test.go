package config

import (
	"slices"
	"strings"
	"testing"
)

func TestPolicyDefaultIsValidated(t *testing.T) {
	const v1 = "version: 1\ntargets:\n  crm:\n    base_url: http://127.0.0.1:1\n    policy: { default: %s }\n"
	for _, ok := range []string{"deny", "require_approval", "allow"} {
		if c, err := loadText(t, strings.Replace(v1, "%s", ok, 1)); err != nil || c.Targets["crm"].Policy.Default != ok {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for name, text := range map[string]string{
		"a target":     strings.Replace(v1, "%s", "Allow", 1),
		"an action":    "version: 1\nactions:\n  act: { command: \"true\", policy: { default: yes_please } }\n",
		"the breaker":  "version: 1\ncircuit_breaker: { max_open_uncertain: 3, default: allow }\ntargets: { crm: { base_url: \"http://127.0.0.1:1\" } }\n",
		"a v2 target":  "version: 2\nproject: p\nagents: { a: { targets: [crm] } }\ntargets:\n  crm:\n    designate: { http: { url: \"https://crm.example.com\" } }\n    allow: [\"POST /x\"]\n    policy: { default: permit }\n",
		"v2, no reply": "version: 2\nproject: p\nagents: { a: { targets: [crm] } }\ntargets:\n  crm:\n    designate: { http: { url: \"https://crm.example.com\" } }\n    allow: [\"POST /x\"]\n    require_approval: false\n",
	} {
		if _, err := loadText(t, text); err == nil || !strings.Contains(err.Error(), "default") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestUndecidedDefaults(t *testing.T) {
	c := &Config{
		Targets: map[string]TargetConfig{
			"open": {}, "rules": {Policy: &PolicyConfig{DenyIf: StringList{"a > 1"}}},
			"held": {RequireApproval: true}, "said": {Policy: &PolicyConfig{Default: DefaultDeny}},
		},
		Actions: map[string]Action{"act": {}, "done": {Policy: &PolicyConfig{Default: DefaultAllow}}},
	}
	if got, want := c.UndecidedDefaults(), []string{"action act", "target open", "target rules"}; !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

// What a version 2 file says about writes that no rule matches, and how seigo
// config explain puts it.
func TestV2PolicyDefault(t *testing.T) {
	for _, c := range []struct {
		name, target, def string
		approve           bool
		explain           string
	}{
		{"the template holds", "", "", true, "always"},
		{"allow", "    policy: { default: allow }\n", "allow", false, "never"},
		{"deny", "    policy: { default: deny }\n", "deny", false, "any other write is refused"},
		{"deny, some held", "    policy: { default: deny, require_approval_if: [\"n > 1\"] }\n", "deny", false, "if n > 1, any other write is refused"},
		{"deny, some sent", "    policy: { default: deny, auto_approve_if: [\"n < 1\"] }\n", "deny", false, "never if n < 1, any other write is refused"},
		{"require_approval", "    policy: { default: require_approval, auto_approve_if: [\"n < 1\"] }\n", "require_approval", false, "otherwise unless n < 1"},
		{"allow, and held after all", "    require_approval: true\n    policy: { default: allow }\n", "allow", true, "always"},
		{"allow, some held", "    require_approval: false\n    policy: { default: allow, require_approval_if: [\"n > 1\"] }\n", "allow", false, "if n > 1"},
		{"a pivot holds what is allowed", "    effect: pivot\n    policy: { default: allow, auto_approve_if: [\"n < 1\"] }\n", "allow", false, "always"},
		{"a pivot allows nothing", "    effect: pivot\n    policy: { default: deny, auto_approve_if: [\"n < 1\"] }\n", "deny", false, "if n < 1, any other write is refused"},
	} {
		cfg, err := loadText(t, "version: 2\nproject: p\nagents: { a: { targets: [crm] } }\noperators: { o: {} }\ntargets:\n  crm:\n    designate: { http: { url: \"https://crm.example.com\" } }\n    allow: [\"POST /x\"]\n    probe: { http: { url: \"https://crm.example.com/x\", json_field: status, json_equals: done } }\n"+c.target)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		got := cfg.Targets["crm"]
		if got.Policy == nil {
			got.Policy = &PolicyConfig{}
		}
		if got.Policy.Default != c.def || got.RequireApproval != c.approve {
			t.Errorf("%s: default %q, require_approval %v", c.name, got.Policy.Default, got.RequireApproval)
		}
		if said := approval(got); !strings.Contains(said, c.explain) {
			t.Errorf("%s: explained as %q", c.name, said)
		}
	}
	stripe, err := loadText(t, "version: 2\nproject: p\nagents: { a: { targets: [pay] } }\ntargets:\n  pay:\n    designate: { stripe: { max_amount: 5000, approve_above: 1000 } }\n")
	if err != nil || stripe.Targets["pay"].Policy.Default != DefaultAllow || stripe.Targets["pay"].RequireApproval {
		t.Errorf("approve_above: %+v %v", stripe, err)
	}
}
