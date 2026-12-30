package server

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/tracectx"
)

// What a target learns about Seigo, and what Seigo learns from a target that is
// asked too often.

// cleanEgress takes out every header that names Seigo or a proxy on the way. A
// provider on the internet has no use for them: they show how the network behind
// is built, and a firewall may refuse them. What stays was asked for in seigo.yaml:
// the fence token with fence_token_header, and the claim with heartbeat_timeout. The
// trace context of a caller is only there with trace_context.
// It runs before the headers: of the target are set, which are sent as written.
func cleanEgress(h http.Header, target config.TargetConfig) {
	for name := range h {
		switch lower := strings.ToLower(name); {
		case target.FenceTokenHeader && strings.EqualFold(name, protocol.HeaderFenceToken):
		case target.Heartbeat() > 0 && (strings.EqualFold(name, protocol.HeaderRunID) ||
			strings.EqualFold(name, protocol.HeaderDispatchOwner) || strings.EqualFold(name, protocol.HeaderDispatchGeneration)):
		case strings.HasPrefix(lower, "x-seigo-"), strings.HasPrefix(lower, "x-forwarded-"), lower == "forwarded", lower == "via":
			delete(h, name)
		}
	}
}

// traceOf is the trace context of a request, if it has one that can be read.
func traceOf(r *http.Request) tracectx.Context {
	return tracectx.Parse(r.Header.Values(tracectx.HeaderParent), r.Header.Values(tracectx.HeaderState))
}

// maxRetryAfter bounds how long a target can hold a run. An operator can settle the
// run at any time.
const maxRetryAfter = 24 * time.Hour

// retryAfter reads how long a target that answered 429 or 503 wants to be left
// alone: a number of seconds or a date (RFC 9110, section 10.2.3). It is 0 if the
// target does not say.
func retryAfter(status int, h http.Header, now time.Time) time.Duration {
	if status != http.StatusTooManyRequests && status != http.StatusServiceUnavailable {
		return 0
	}
	text := strings.TrimSpace(h.Get("Retry-After"))
	if at, err := http.ParseTime(text); err == nil {
		return min(max(0, at.Sub(now)), maxRetryAfter)
	}
	if text == "" || strings.Trim(text, "0123456789") != "" {
		return 0
	}
	seconds, err := strconv.ParseInt(text, 10, 64)
	if err != nil || seconds > int64(maxRetryAfter/time.Second) { // out of range
		return maxRetryAfter
	}
	return time.Duration(seconds) * time.Second
}

// setRetryAfter rounds up: a caller that comes back early would be sent away again.
func setRetryAfter(h http.Header, d time.Duration) {
	h.Set("Retry-After", strconv.FormatInt(int64((d+time.Second-1)/time.Second), 10))
}
