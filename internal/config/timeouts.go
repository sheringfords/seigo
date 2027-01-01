package config

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Timeouts are three limits that answer three questions. None of them says that a
// request had no effect: whoever stops waiting knows less, not more. A run whose
// attempt or heartbeat is over becomes UNCERTAIN, and the quiescence window is
// counted from the attempt timeout, never from the heartbeat.
type Timeouts struct {
	// AttemptTimeout is how long one attempt waits for its answer. "timeout" is the
	// older name of it.
	AttemptTimeout string `yaml:"attempt_timeout,omitempty"`
	// HeartbeatTimeout is how long a worker may be silent before its claim ends. It
	// is for workers that call POST /v1/runs/{id}/heartbeat. Without it, no
	// heartbeat is expected.
	HeartbeatTimeout string `yaml:"heartbeat_timeout,omitempty"`
	// TotalDeadline is how long after its admission a run may still be sent. A run
	// that waits for an approval fails then.
	TotalDeadline string `yaml:"total_deadline,omitempty"`
}

// MinHeartbeatTimeout is the shortest heartbeat_timeout. A shorter one would end
// claims because of ordinary delays.
const MinHeartbeatTimeout = time.Second

// DefaultApprovalDeadline is how long an approval hold stays open when
// total_deadline is not set, so held runs do not wait forever.
const DefaultApprovalDeadline = 24 * time.Hour

// attempt returns the attempt timeout, or 0 when none is set. old is the value of
// the field "timeout".
func (t Timeouts) attempt(old string) (time.Duration, error) {
	name, text := "attempt_timeout", strings.TrimSpace(t.AttemptTimeout)
	old = strings.TrimSpace(old)
	if text == "" {
		name, text = "timeout", old
	}
	if text == "" {
		return 0, nil
	}
	d, err := positive(name, text)
	if err != nil || old == "" {
		return d, err
	}
	if o, err := positive("timeout", old); err != nil || o != d {
		return 0, errors.Join(err, fmt.Errorf("attempt_timeout %q and timeout %q differ: timeout is the older name of attempt_timeout, so set one of them", t.AttemptTimeout, old))
	}
	return d, nil
}

func positive(name, text string) (time.Duration, error) {
	d, err := time.ParseDuration(text)
	if err != nil {
		return 0, fmt.Errorf("invalid %s %q: %w", name, text, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("%s must be positive, got %q", name, text)
	}
	return d, nil
}

// Heartbeat is the heartbeat timeout, or 0 when no heartbeat is expected.
func (t Timeouts) Heartbeat() time.Duration { return orZero("heartbeat_timeout", t.HeartbeatTimeout) }

// Total is the total deadline, or 0 when there is none.
func (t Timeouts) Total() time.Duration { return orZero("total_deadline", t.TotalDeadline) }

func orZero(name, text string) time.Duration {
	d, err := positive(name, strings.TrimSpace(text))
	if err != nil {
		return 0
	}
	return d
}

// validate checks the limits against each other. attempt is the one in force.
func (t Timeouts) validate(attempt time.Duration) error {
	if text := strings.TrimSpace(t.HeartbeatTimeout); text != "" {
		d, err := positive("heartbeat_timeout", text)
		if err != nil {
			return err
		}
		if d < MinHeartbeatTimeout {
			return fmt.Errorf("heartbeat_timeout %q is under the minimum of %s", text, MinHeartbeatTimeout)
		}
		if d >= attempt {
			return fmt.Errorf("heartbeat_timeout %q must be shorter than the attempt timeout of %s", text, attempt)
		}
	}
	if text := strings.TrimSpace(t.TotalDeadline); text != "" {
		d, err := positive("total_deadline", text)
		if err != nil {
			return err
		}
		if d < attempt {
			return fmt.Errorf("total_deadline %q must not be shorter than the attempt timeout of %s", text, attempt)
		}
	}
	return nil
}
