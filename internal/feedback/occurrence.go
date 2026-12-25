package feedback

import "github.com/sheringfords/seigo/internal/store"

// OpenOccurrence judges the previous occurrence of a call, or nil if there was
// none. It returns nil if the next one may be admitted, and otherwise the body
// of the refusal, which speaks about the previous one.
func OpenOccurrence(previous *store.RunRecord) map[string]any {
	if previous == nil {
		return map[string]any{"error": CodeOccurrenceGap}
	}
	body := map[string]any{"run_id": previous.ID, "operation_key": previous.IdempotencyKey, "state": previous.State}
	switch previous.State {
	case store.StateReported, store.StateVerified, store.StateFailed, store.StateReconciled:
		return nil
	case store.StateAwaitingApproval:
		body["approval_required"] = true
	case store.StateUncertain:
		body["error"], body["blocked_blind_replay"] = CodeBlockedReplay, true
	default:
		body["error"] = CodeOccurrenceOpen
	}
	return body
}
