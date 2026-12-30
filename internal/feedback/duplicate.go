package feedback

import "encoding/json"

// MarkDuplicate puts MetaDuplicateOf into the result of a stored JSON-RPC response, so
// that a client which sees no headers can tell an earlier answer from a new one. A
// message without an object as its result stays as it is.
func MarkDuplicate(msg []byte, runID string) []byte {
	var m map[string]json.RawMessage
	if json.Unmarshal(msg, &m) != nil {
		return msg
	}
	marked, ok := MarkResult(m["result"], runID)
	if !ok {
		return msg
	}
	m["result"] = marked
	return marshal(m)
}

// MarkResult is MarkDuplicate for the result alone.
func MarkResult(raw json.RawMessage, runID string) (json.RawMessage, bool) {
	var result, meta map[string]json.RawMessage
	if json.Unmarshal(raw, &result) != nil || result == nil {
		return raw, false
	}
	if old, ok := result["_meta"]; ok && json.Unmarshal(old, &meta) != nil {
		return raw, false
	}
	if meta == nil {
		meta = map[string]json.RawMessage{}
	}
	meta[MetaDuplicateOf] = marshal(runID)
	result["_meta"] = marshal(meta)
	return marshal(result), true
}
