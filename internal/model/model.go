// Package model holds plain data that several layers share: what a policy says,
// what a circuit breaker allows, and the rows of the rules that people made
// from a disengagement. It decides nothing, reads nothing and imports nothing
// of Seigo, so internal/policy and internal/rules can use these types without
// a dependency on the configuration loader or on a database.
package model

import (
	"fmt"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// StringList unmarshals either a single YAML string or a YAML sequence of strings.
type StringList []string

func (s *StringList) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		var single string
		if err := value.Decode(&single); err != nil {
			return err
		}
		if strings.TrimSpace(single) != "" {
			*s = []string{single}
		}
		return nil
	case yaml.SequenceNode:
		var list []string
		if err := value.Decode(&list); err != nil {
			return err
		}
		*s = list
		return nil
	default:
		return fmt.Errorf("expected string or list of strings, got YAML kind %d", value.Kind)
	}
}

// PolicyConfig defines deterministic parameter-aware threshold rules, rate limits,
// and circuit-breaker limits (no arbitrary code eval).
type PolicyConfig struct {
	// Default decides about a call that no rule matched: deny, require_approval
	// or allow. Without it (and without a policy) such a call is refused, unless
	// require_approval: true says that an operator decides. It never overrides
	// deny_if, grants or allowlists.
	Default string `yaml:"default,omitempty" json:"Default,omitempty"` // omitempty: no revision changes with an upgrade

	DenyIf            StringList `yaml:"deny_if,omitempty"`
	RequireApprovalIf StringList `yaml:"require_approval_if,omitempty"`
	AutoApproveIf     StringList `yaml:"auto_approve_if,omitempty"`
	MaxRunsPerWindow  int        `yaml:"max_runs_per_window,omitempty"`
	Window            string     `yaml:"window,omitempty"`
	MaxOpenUncertain  int        `yaml:"max_open_uncertain,omitempty"`
	GlobalCircuit     bool       `yaml:"global_circuit,omitempty"`

	// Currency is the only currency (ISO 4217) that a call may be in. A call that
	// names another one or none is refused, because the amounts in the rules are
	// meant in this one. CurrencyField is the parameter that states it, "currency"
	// if it is not set.
	Currency      string `yaml:"currency,omitempty" json:"Currency,omitempty"`
	CurrencyField string `yaml:"currency_field,omitempty" json:"CurrencyField,omitempty"`
}

// Values of PolicyConfig.Default.
const (
	DefaultDeny            = "deny"
	DefaultRequireApproval = "require_approval"
	DefaultAllow           = "allow"
)

// The names of the rate limits that one action can have: of its target's policy
// and of the global circuit_breaker block.
const (
	TargetLimit  = "target"
	BreakerLimit = "breaker"
)

// RateLimit allows Max calls of Action in any Window. Limits of the same action
// with different names have places of their own.
type RateLimit struct {
	Name   string
	Action string
	Max    int
	Window time.Duration
}

// CircuitLimit is a circuit breaker's limit on the runs whose outcome is
// unknown. Scope is an action name, a prefix ending in "*", or "" for all.
type CircuitLimit struct {
	Scope string
	Max   int
}

// ShadowRecord is one disengagement or one rule. Only rules can be retired.
type ShadowRecord struct {
	Tenant, App, ID, CreatedAt, JSON string
	RetiredBy, RetiredAt             string
	// Mode is enforce or observe, for rules only. It counts as enforce when it
	// is anything else than observe.
	Mode, ModeBy, ModeAt string
}

// RuleCatch is one thing that a rule matched. ID names it: a run, a session or
// a read. While the row is kept, a rule catches it once, whatever the number of
// attempts.
type RuleCatch struct {
	Tenant    string `json:"-"`
	App       string `json:"app"`
	RuleID    string `json:"rule_id"`
	ID        string `json:"id"`
	Mode      string `json:"mode"` // enforce: it was refused; observe: it was not
	Surface   string `json:"surface"`
	Principal string `json:"principal,omitempty"`
	CaughtAt  string `json:"caught_at"`
	// FalseBy is the steward who said that the rule should not have matched.
	FalseBy string `json:"false_reject_by,omitempty"`
	FalseAt string `json:"false_reject_at,omitempty"`
}
