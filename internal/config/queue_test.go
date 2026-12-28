package config

import (
	"strings"
	"testing"
	"time"
)

func TestLockQueue(t *testing.T) {
	with := func(change func(*LockQueue)) LockQueue {
		q := DefaultLockQueue
		change(&q)
		return q
	}
	for _, c := range []struct {
		name, text string
		want       LockQueue
		bad        string // part of the error
	}{
		{"nothing", "", LockQueue{}, ""},
		{"fail_fast", "concurrency_mode: fail_fast\n", LockQueue{}, ""},
		{"fifo", "concurrency_mode: fifo\n", DefaultLockQueue, ""},
		{"one value", "concurrency_mode: fifo\nconcurrency_queue: { max_queue_depth: 100 }\n", with(func(q *LockQueue) { q.Depth = 100 }), ""},
		{"all", "concurrency_mode: fifo\nconcurrency_queue: { max_queue_depth: 1, max_tenant_queued: 2, queue_timeout: 3s, codel_target: 40ms, codel_interval: 500ms }\n",
			LockQueue{true, 1, 2, 3 * time.Second, 40 * time.Millisecond, 500 * time.Millisecond}, ""},
		{"no such mode", "concurrency_mode: lifo\n", LockQueue{}, "concurrency_mode"},
		{"a queue for nobody", "concurrency_queue: { max_queue_depth: 1 }\n", LockQueue{}, "needs concurrency_mode: fifo"},
		{"negative depth", "concurrency_mode: fifo\nconcurrency_queue: { max_queue_depth: -1 }\n", LockQueue{}, "max_queue_depth"},
		{"too many", "concurrency_mode: fifo\nconcurrency_queue: { max_tenant_queued: 10001 }\n", LockQueue{}, "max_tenant_queued"},
		{"longer than a lock", "concurrency_mode: fifo\nconcurrency_queue: { queue_timeout: 21s }\n", LockQueue{}, "queue_timeout"},
		{"no time", "concurrency_mode: fifo\nconcurrency_queue: { queue_timeout: 0s }\n", LockQueue{}, "queue_timeout"},
		{"not a time", "concurrency_mode: fifo\nconcurrency_queue: { codel_interval: soon }\n", LockQueue{}, "codel_interval"},
		{"target over interval", "concurrency_mode: fifo\nconcurrency_queue: { codel_target: 200ms }\n", LockQueue{}, "longer than codel_interval"},
	} {
		for version, file := range map[string]string{
			"v1": "version: 1\ntargets: { aa: { base_url: http://127.0.0.1:1 } }\n",
			"v2": "version: 2\ntargets: { aa: { designate: { http: { url: http://127.0.0.1:1 } } } }\n",
		} {
			cfg, err := loadText(t, file+c.text)
			if c.bad != "" {
				if err == nil || !strings.Contains(err.Error(), c.bad) {
					t.Errorf("%s %s: %v", version, c.name, err)
				}
				continue
			}
			if err != nil {
				t.Errorf("%s %s: %v", version, c.name, err)
				continue
			}
			if got, err := cfg.LockQueue(); got != c.want || err != nil {
				t.Errorf("%s %s: %+v %v", version, c.name, got, err)
			}
		}
	}
	if q, err := (*Config)(nil).LockQueue(); q.FIFO || err != nil {
		t.Errorf("without a configuration: %+v %v", q, err)
	}
}
