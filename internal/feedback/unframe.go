package feedback

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/sheringfords/seigo/internal/protocol"
)

// Unframe undoes Respond for a client of /mcp/<target>. If the answer is
// Seigo's own, it returns the HTTP status that it stands for and the body as the
// REST routes write it, with "error" and "run_id". Any other answer is returned
// as it is.
func Unframe(h http.Header, status int, raw []byte) (int, []byte) {
	stands, err := strconv.Atoi(h.Get(protocol.HeaderAnswerStatus))
	if err != nil {
		return status, raw
	}
	type carrier struct {
		Seigo *Envelope `json:"seigo"`
	}
	var msg struct {
		Result struct {
			Structured carrier           `json:"structuredContent"`
			Meta       map[string]string `json:"_meta"`
		} `json:"result"`
		Error struct {
			Data carrier `json:"data"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &msg) != nil {
		return stands, raw
	}
	e := msg.Result.Structured.Seigo
	if e == nil {
		e = msg.Error.Data.Seigo
	}
	if e == nil {
		return stands, raw
	}
	body := map[string]any{"run_id": e.RunID}
	for k, v := range map[string]string{"duplicate_of": e.DuplicateOf, "state": msg.Result.Meta[metaState], "operation_key": msg.Result.Meta[metaKey]} {
		if v != "" {
			body[k] = v
		}
	}
	e.OperatorHint = msg.Result.Meta[metaHint]
	e.Extend(body)
	switch e.Outcome {
	case Done:
		if e.Code == CodeDuplicateCall {
			body["error"] = e.Code
		}
	case AwaitingApproval:
		body["approval_required"] = true
	default:
		body["error"] = e.Code
	}
	return stands, marshal(body)
}
