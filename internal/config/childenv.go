package config

// Child process environment (T11, invariant I6).
//
// Shell actions, cmd probes and other child processes must not inherit the
// credentials that only the broker may resolve, nor Seigo's own control-plane
// secrets. A secret_ref with provider "env" declares that the named variable
// belongs to the broker; ChildEnviron removes it, together with the fixed
// control-plane names below, from every child environment.
//
// Limit: this is environment hygiene, not a sandbox. A child process can
// still read files the seigo process can read (including file-provider
// secrets) unless it runs in an externally isolated worker.

import (
	"os"
	"slices"
	"strings"
	"sync"
)

// ControlPlaneEnv lists variables that hold Seigo's own credentials.
var ControlPlaneEnv = []string{
	"VAULT_TOKEN",
	"SEIGO_DSN",
	"SEIGO_TEST_PG_DSN",
	"SEIGO_OPERATOR_TOKEN",
	"SEIGO_AGENT_TOKEN",
	"SEIGO_INSPECT_TOKEN",
	"SEIGO_NOTIFY_SECRET",
	"SEIGO_NOTIFY_INBOUND_SECRET",
	"SEIGO_WEBHOOK_URL",
}

var (
	brokerEnvMu sync.RWMutex
	brokerEnv   = map[string]struct{}{}
)

// RegisterBrokerSecretEnv marks environment variable names as broker-only.
// Registration is process-wide and additive.
func RegisterBrokerSecretEnv(names ...string) {
	brokerEnvMu.Lock()
	defer brokerEnvMu.Unlock()
	for _, n := range names {
		if n = strings.TrimSpace(n); n != "" {
			brokerEnv[n] = struct{}{}
		}
	}
}

// BrokerSecretEnvNames returns every environment variable this config
// declares as broker-held: env-provider secret_refs of targets and of action
// or target reconcile probes, and reconcile signing keys.
func (c *Config) BrokerSecretEnvNames() []string {
	if c == nil {
		return nil
	}
	var out []string
	addRefs := func(refs []SecretRef) {
		for _, r := range refs {
			if strings.EqualFold(strings.TrimSpace(r.Provider), "env") {
				out = append(out, strings.TrimSpace(r.Ref))
			}
		}
	}
	var addRC func(rc *ReconcileConfig)
	addRC = func(rc *ReconcileConfig) {
		if rc == nil {
			return
		}
		for i := range rc.Witnesses {
			addRC(&rc.Witnesses[i])
		}
		addRefs(rc.SecretRefs)
		for _, name := range []string{rc.SigningKeyEnv, rc.DSNEnv} {
			if name != "" {
				out = append(out, name)
			}
		}
	}
	for _, tokens := range []map[string]string{c.AgentTokenEnv, c.OperatorTokenEnv} {
		for _, name := range tokens {
			out = append(out, name)
		}
	}
	for _, t := range c.Targets {
		addRefs(t.SecretRefs)
		addRC(t.Reconcile)
	}
	for _, a := range c.Actions {
		addRC(a.Reconcile)
	}
	if c.Shadow != nil {
		for _, app := range c.Shadow.Apps {
			if db := app.Database; db != nil {
				for _, name := range []string{db.DSNEnv, db.PromotionDSNEnv} {
					if name != "" {
						out = append(out, name)
					}
				}
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// RegisterBrokerEnv registers c's broker-held variable names.
func (c *Config) RegisterBrokerEnv() { RegisterBrokerSecretEnv(c.BrokerSecretEnvNames()...) }

// DeniedChildEnv reports whether name must not reach a child process.
func DeniedChildEnv(name string) bool {
	if slices.Contains(ControlPlaneEnv, name) {
		return true
	}
	brokerEnvMu.RLock()
	defer brokerEnvMu.RUnlock()
	_, ok := brokerEnv[name]
	return ok
}

// ChildEnviron returns os.Environ() without denied variables, followed by
// extra. Entries in extra that name a denied variable are dropped too, so a
// rendered template cannot re-export a broker secret.
func ChildEnviron(extra ...string) []string {
	return FilterEnv(append(os.Environ(), extra...))
}

// FilterEnv removes denied variables from a KEY=VALUE list.
func FilterEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if DeniedChildEnv(name) {
			continue
		}
		out = append(out, kv)
	}
	return out
}
