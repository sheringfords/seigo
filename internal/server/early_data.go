package server

import (
	"net/http"

	"github.com/sheringfords/seigo/internal/feedback"
)

// headerEarlyData is set by a proxy in front of Seigo on a request that it got in TLS
// 1.3 early data, before the handshake was complete (RFC 8470). Whoever recorded such
// a request on the network can send it once more.
const headerEarlyData = "Early-Data"

const problemTypeTooEarly = "https://seigo.dev/problems/too-early"

// inEarlyData reports whether r came in early data. Only "1" is a valid value, and
// RFC 8470 has every other one read as "1", too.
func inEarlyData(r *http.Request) bool { return len(r.Header.Values(headerEarlyData)) > 0 }

// refuseEarlyWrite answers 425 to a write in early data. The caller, or the proxy for
// it, sends the same request again once the handshake is complete. It runs before the
// authentication, because a DPoP proof is used up there and the second request has the
// same one: this refusal must leave nothing in the store.
func refuseEarlyWrite(w http.ResponseWriter, r *http.Request) (refused bool) {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	if !inEarlyData(r) {
		return false
	}
	writeProblem(w, http.StatusTooEarly, problemTypeTooEarly, "Too Early", "a write is not taken from TLS early data, which can be replayed",
		map[string]any{"error": feedback.CodeTooEarly})
	return true
}
