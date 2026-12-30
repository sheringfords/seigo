package config

import (
	"fmt"
	"slices"
	"time"
)

// MaxWorkerTimeout bounds the attempt of a worker target. The lock of a run has to
// outlast its claim, and nobody renews it for a worker, so the two together must fit
// into the longest lock.
const MaxWorkerTimeout = 4*time.Minute + 30*time.Second

// validateWorker checks a target whose effects are carried out by workers of its own,
// through /v1/effects. Seigo sends nothing there, so a setting that is about sending
// would only look as if it did something.
func (t TargetConfig) validateWorker() error {
	for _, f := range []struct {
		name string
		set  bool
	}{
		{"base_url", t.BaseURL != ""}, {"headers", len(t.Headers) > 0}, {"secret_refs", len(t.SecretRefs) > 0},
		{"allow_routes", len(t.AllowRoutes) > 0}, {"read_only_routes", len(t.ReadOnlyRoutes) > 0}, {"keep_alive_reads", len(t.KeepAliveReads) > 0},
		{"mcp_passthrough_methods", len(t.MCPPassthroughMethods) > 0}, {"fence_token_header", t.FenceTokenHeader}, {"trace_context", t.TraceContext},
	} {
		if f.set {
			return fmt.Errorf("a worker target has no %s: Seigo sends nothing to it", f.name)
		}
	}
	reads := t.Effect == string(EffectReadOnly)
	for _, effect := range t.ToolEffects {
		reads = reads || effect == string(EffectReadOnly)
	}
	if reads {
		return fmt.Errorf("a worker target has no %s effects: a read needs no claim", EffectReadOnly)
	}
	if d := t.TimeoutDuration(); d > MaxWorkerTimeout {
		return fmt.Errorf("the attempt timeout of %s is over the limit of %s for a worker target", d, MaxWorkerTimeout)
	}
	return nil
}

// v2Worker is a system that agents or services of your own change themselves, for
// example with SQL or an RPC, under a claim from Seigo.
type v2Worker struct {
	Actions []string `yaml:"actions"` // required
}

func (w *v2Worker) compile(out *TargetConfig, note func(string, any, string)) error {
	out.Worker = true
	if len(w.Actions) == 0 {
		return fmt.Errorf("designate.worker needs actions")
	}
	for _, a := range w.Actions {
		if a == "" || slices.Contains(out.AllowTools, a) {
			return fmt.Errorf("the action %q is empty or listed twice", a)
		}
		out.AllowTools = append(out.AllowTools, a)
	}
	note("allow_tools", out.AllowTools, "from actions: every other action is refused")
	return nil
}
