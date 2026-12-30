package config

import (
	"fmt"
	"path"
	"strings"
	"time"
)

// OverloadConfig bounds the work that seigo serve takes at once. What is left out
// has the default of DefaultOverload.
type OverloadConfig struct {
	// DataSlots is for the calls of agents, reads included, from their admission to
	// their answer.
	DataSlots int `yaml:"data_slots,omitempty"`
	// ControlSlots is for operators: quarantine, revocation, reconciliation and
	// everything else that only needs the store. As many again are for approvals and
	// repairs, which also send calls.
	ControlSlots int `yaml:"control_slots,omitempty"`
	// ShadowSlots is for steps of shadow sessions that copy, verify or replay.
	ShadowSlots int `yaml:"shadow_slots,omitempty"`
	// ProbeSlots is for operators who ask a target what became of a call.
	ProbeSlots int `yaml:"probe_slots,omitempty"`
	// WaitSlots is for those who wait for a run with GET /v1/runs/{id}/wait.
	WaitSlots int `yaml:"wait_slots,omitempty"`
	// QueueWait is how long a request waits for a slot before it gets a 503. In front
	// of approvals, probes and shadow steps, which are slow, it is ten times as long.
	QueueWait string `yaml:"queue_wait,omitempty"`
	// BodyBytes is for all request and answer bodies in memory, and
	// BodyBytesPerCaller for those of one tenant and for those of one agent.
	BodyBytes          int64 `yaml:"body_bytes,omitempty"`
	BodyBytesPerCaller int64 `yaml:"body_bytes_per_caller,omitempty"`
}

// Overload is an OverloadConfig with every value set.
type Overload struct {
	Data, Control, Shadow, Probe int
	Waiters                      int           // how many wait for a run
	Wait                         time.Duration // for a slot
	Bytes, BytesPerCaller        int64
}

// DefaultOverload fits a SQLite store. A commit that waits for the disk takes up to
// 5 ms, there is one writer, and the last of 32 waits about 150 ms for its turn. Shadow
// steps have as many slots, because the number of live sessions is limited as well.
var DefaultOverload = Overload{Data: 32, Control: 8, Shadow: 32, Probe: 8, Waiters: 256, Wait: 2 * time.Second, Bytes: 64 << 20, BytesPerCaller: 8 << 20}

// Limits resolves the overload block.
func (c *Config) Limits() (Overload, error) {
	out := DefaultOverload
	o := c.Overload
	if o == nil {
		return out, nil
	}
	for _, f := range []struct {
		name  string
		value int
		into  *int
	}{{"data_slots", o.DataSlots, &out.Data}, {"control_slots", o.ControlSlots, &out.Control},
		{"shadow_slots", o.ShadowSlots, &out.Shadow}, {"probe_slots", o.ProbeSlots, &out.Probe}, {"wait_slots", o.WaitSlots, &out.Waiters}} {
		if f.value < 0 || f.value > 10000 {
			return DefaultOverload, fmt.Errorf("overload.%s %d must be 1..10000", f.name, f.value)
		}
		if f.value > 0 {
			*f.into = f.value
		}
	}
	if o.QueueWait != "" {
		d, err := time.ParseDuration(o.QueueWait)
		if err != nil || d <= 0 || d > time.Minute {
			return DefaultOverload, fmt.Errorf("invalid overload.queue_wait %q (want a duration up to 1m)", o.QueueWait)
		}
		out.Wait = d
	}
	if o.BodyBytes < 0 || o.BodyBytesPerCaller < 0 {
		return DefaultOverload, fmt.Errorf("overload: body_bytes and body_bytes_per_caller must not be negative")
	}
	if o.BodyBytes > 0 {
		out.Bytes = o.BodyBytes
		out.BytesPerCaller = min(out.BytesPerCaller, out.Bytes)
	}
	if o.BodyBytesPerCaller > 0 {
		out.BytesPerCaller = o.BodyBytesPerCaller
	}
	if out.BytesPerCaller > out.Bytes {
		return DefaultOverload, fmt.Errorf("overload: body_bytes_per_caller %d is more than body_bytes %d", out.BytesPerCaller, out.Bytes)
	}
	return out, nil
}

// Connections returns how many connections to PostgreSQL a server needs that is full:
// one for each call of an agent and a few for the work in the background, and, apart
// from these, one for each request of an operator and a few for health checks and
// approvals, which wait for targets most of the time.
func (o Overload) Connections() (agents, operators int) {
	const more = 4
	return o.Data + more, o.Control + more
}

// ReusesConnection reports whether a request may go over a connection that an
// earlier one left open. On such a connection Go's client can send a request twice,
// so keep_alive_reads has to name the route: that a request is a GET does not show
// that it changes nothing.
func (t TargetConfig) ReusesConnection(method, cleanPath string) bool {
	for _, rt := range t.KeepAliveReads {
		m, prefix, err := parseKeepAliveRead(rt)
		if err == nil && m == method && pathHasPrefix(cleanPath, prefix) {
			return isRead(m) || t.EffectForRequest(method, cleanPath) == EffectReadOnly
		}
	}
	return false
}

func isRead(method string) bool { return method == "GET" || method == "HEAD" }

func parseKeepAliveRead(s string) (method, prefix string, err error) {
	fields := strings.Fields(s)
	if len(fields) != 2 {
		return "", "", fmt.Errorf("keep_alive_reads entry %q must be \"METHOD /path\"", s)
	}
	method, prefix = strings.ToUpper(fields[0]), fields[1]
	if !strings.HasPrefix(prefix, "/") || strings.ContainsAny(prefix, "?#%*") || path.Clean(prefix) != strings.TrimSuffix(prefix, "/") && prefix != "/" {
		return "", "", fmt.Errorf("keep_alive_reads entry %q: path must be a clean absolute path without query, fragment, escapes, or wildcards", s)
	}
	return method, strings.TrimSuffix(prefix, "/"), nil
}

func validateKeepAliveReads(name string, t TargetConfig) error {
	for _, rt := range t.KeepAliveReads {
		m, prefix, err := parseKeepAliveRead(rt)
		if err != nil {
			return fmt.Errorf("target %q: %w", name, err)
		}
		if !isRead(m) && t.EffectForRequest(m, prefix) != EffectReadOnly {
			return fmt.Errorf("target %q: keep_alive_reads entry %q: a %s must be in read_only_routes as well", name, rt, m)
		}
	}
	return nil
}
