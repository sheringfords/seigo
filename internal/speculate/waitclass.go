package speculate

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/sheringfords/seigo/internal/protocol"
)

const (
	HeaderWaitClass = "X-Seigo-Wait-Class"
	HeaderEstWaitMs = "X-Seigo-Est-Wait-Ms"
)

type WaitClass string

const (
	WaitFastFenced        WaitClass = "fast_fenced"
	WaitReconciling       WaitClass = "reconciling"
	WaitHumanApprovalLong WaitClass = "human_approval_long"
)

type WaitHint struct {
	Class     WaitClass
	EstWaitMs int64
}

// ClassifyWait emits advisory scheduler metadata, never permission to execute.
// Zero milliseconds means unknown, not a promise of immediate completion.
func ClassifyWait(state string, effect protocol.EffectClass, estMs int64) WaitHint {
	if estMs < 0 {
		estMs = 0
	}
	class := WaitHumanApprovalLong // conservative for unknown state/effect.
	switch strings.ToUpper(strings.TrimSpace(state)) {
	case "AWAITING_APPROVAL", "APPROVAL_REQUIRED":
		class = WaitHumanApprovalLong
	case "UNCERTAIN", "RECONCILING", "COMPENSATION_UNCERTAIN":
		class = WaitReconciling
	case "VERIFIED", "REPORTED_SUCCESS", "FAILED", "RECONCILED", "ABORTED":
		class = WaitFastFenced
	case "PENDING", "AUTHORIZED", "DISPATCHED", "":
		if effect == protocol.EffectReadOnly || effect == protocol.EffectIdempotent {
			class = WaitFastFenced
		}
	}
	return WaitHint{class, estMs}
}

func ApplyWaitHeaders(h http.Header, hint WaitHint) {
	if h == nil {
		return
	}
	switch hint.Class {
	case WaitFastFenced, WaitReconciling, WaitHumanApprovalLong:
	default:
		hint.Class = WaitHumanApprovalLong
	}
	if hint.EstWaitMs < 0 {
		hint.EstWaitMs = 0
	}
	h.Set(HeaderWaitClass, string(hint.Class))
	h.Set(HeaderEstWaitMs, strconv.FormatInt(hint.EstWaitMs, 10))
}
