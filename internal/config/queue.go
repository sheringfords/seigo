package config

import (
	"errors"
	"fmt"
	"time"
)

// The values of concurrency_mode.
const (
	ModeFailFast = "fail_fast"
	ModeFIFO     = "fifo"
)

// QueueConfig bounds the lines in which calls wait for a lock. What is left out has
// the default of DefaultLockQueue.
type QueueConfig struct {
	// MaxQueueDepth is how many calls wait for one resource key.
	MaxQueueDepth int `yaml:"max_queue_depth,omitempty"`
	// MaxTenantQueued is how many calls of one tenant wait, over all keys. Without
	// tenants it counts for each agent.
	MaxTenantQueued int `yaml:"max_tenant_queued,omitempty"`
	// QueueTimeout is how long one call waits in all.
	QueueTimeout string `yaml:"queue_timeout,omitempty"`
	// CoDelTarget is a wait that is fine for any length of time. If every wait is
	// longer for CoDelInterval, calls are turned away at their turn.
	CoDelTarget   string `yaml:"codel_target,omitempty"`
	CoDelInterval string `yaml:"codel_interval,omitempty"`
}

// LockQueue is a QueueConfig with every value set. FIFO is false when nobody waits.
type LockQueue struct {
	FIFO                      bool
	Depth, PerTenant          int
	Timeout, Target, Interval time.Duration
}

// DefaultLockQueue fits DefaultOverload: each call that waits keeps its data slot, so
// one tenant can wait in three quarters of them.
var DefaultLockQueue = LockQueue{FIFO: true, Depth: 32, PerTenant: 24, Timeout: 5 * time.Second, Target: 5 * time.Millisecond, Interval: 100 * time.Millisecond}

// maxQueueTimeout is shorter than any lock lasts: a call can wait for its second lock
// while it holds the first.
const maxQueueTimeout = 20 * time.Second

// LockQueue resolves concurrency_mode and concurrency_queue.
func (c *Config) LockQueue() (LockQueue, error) {
	if c == nil {
		return LockQueue{}, nil
	}
	switch c.ConcurrencyMode {
	case "", ModeFailFast:
		if c.ConcurrencyQueue != nil {
			return LockQueue{}, errors.New("concurrency_queue needs concurrency_mode: fifo")
		}
		return LockQueue{}, nil
	case ModeFIFO:
	default:
		return LockQueue{}, fmt.Errorf("concurrency_mode %q must be %s or %s", c.ConcurrencyMode, ModeFailFast, ModeFIFO)
	}
	out, q := DefaultLockQueue, c.ConcurrencyQueue
	if q == nil {
		return out, nil
	}
	for _, f := range []struct {
		name  string
		value int
		into  *int
	}{{"max_queue_depth", q.MaxQueueDepth, &out.Depth}, {"max_tenant_queued", q.MaxTenantQueued, &out.PerTenant}} {
		if f.value < 0 || f.value > 10000 {
			return LockQueue{}, fmt.Errorf("concurrency_queue.%s %d must be 1..10000", f.name, f.value)
		}
		if f.value > 0 {
			*f.into = f.value
		}
	}
	for _, f := range []struct {
		name, value string
		most        time.Duration
		into        *time.Duration
	}{{"queue_timeout", q.QueueTimeout, maxQueueTimeout, &out.Timeout}, {"codel_target", q.CoDelTarget, time.Minute, &out.Target},
		{"codel_interval", q.CoDelInterval, time.Minute, &out.Interval}} {
		if f.value == "" {
			continue
		}
		d, err := time.ParseDuration(f.value)
		if err != nil || d < time.Millisecond || d > f.most {
			return LockQueue{}, fmt.Errorf("invalid concurrency_queue.%s %q (want a duration from 1ms to %s)", f.name, f.value, f.most)
		}
		*f.into = d
	}
	if out.Target > out.Interval {
		return LockQueue{}, fmt.Errorf("concurrency_queue: codel_target %s is longer than codel_interval %s", out.Target, out.Interval)
	}
	return out, nil
}
