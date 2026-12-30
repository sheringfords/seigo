package feedback

import (
	"testing"

	"github.com/sheringfords/seigo/internal/protocol"
)

// An error of the control plane says whether the same request may come again. After a
// failure in the middle of a change nobody knows, so that is never "retry".
func TestReadControl(t *testing.T) {
	for name, c := range map[string]struct {
		status int
		again  bool
		error  string
		code   string
		want   protocol.Outcome
	}{
		"a change failed inside":           {500, false, CodeInternal, CodeInternal, Uncertain},
		"a read failed inside":             {500, true, CodeInternal, CodeInternal, Retry},
		"a change failed, in words":        {500, false, "the store is away", CodeServerError, Uncertain},
		"a change was cut off":             {502, false, "no answer", CodeServerError, Uncertain},
		"the server takes no change now":   {503, false, "not the leader", CodeServerError, Retry},
		"nothing like it is here":          {501, false, "not supported", CodeNotImplemented, Refused},
		"too many requests":                {429, false, "slow down", CodeInvalidRequest, Retry},
		"a mistake in the request":         {400, false, "invalid JSON", CodeInvalidRequest, Refused},
		"a change that is no longer right": {409, false, "already decided", CodeConflict, Refused},
		"a code with a rule of its own":    {409, false, CodeQuiescence, CodeQuiescence, Retry},
	} {
		body := map[string]any{"error": c.error}
		ReadControl(c.status, c.again, body).Problem(c.status, body)
		if body["code"] != c.code || body["outcome"] != c.want || body["retryable"] != (c.want == Retry) || body["error"] != c.error || body["status"] != c.status {
			t.Errorf("%s: %v", name, body)
		}
	}
	body := map[string]any{"error": "already_settled", "outcome": protocol.OutcomeDone}
	ReadControl(409, true, body).Problem(409, body)
	if body["outcome"] != protocol.OutcomeDone || body["retryable"] != false {
		t.Errorf("an answer with an outcome of its own: %v", body)
	}
}
