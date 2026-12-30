package server

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"

	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/proof"
)

const (
	problemTypeInternal            = "https://seigo.dev/problems/internal-error"
	problemTypeUnsupportedProtocol = "https://seigo.dev/problems/unsupported-protocol"
)

// hideError reports err on the server's log and returns a text for the caller
// that says only which operation failed. The text of an internal error can
// name paths, tables, hosts and values of other callers. The reference is in
// both, so an operator can find the reason of an answer.
func (s *Server) hideError(op string, err error) string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	ref := hex.EncodeToString(b[:])
	s.log.Error(fmt.Sprintf("internal error %s: %s: %s", ref, op, strings.Join(strings.Fields(proof.RedactTextSecrets(err.Error())), " ")))
	return "Seigo could not complete this operation: " + op + ". The server log has the reason under reference " + ref + "."
}

// internalError answers 500 for an error that is not about the request. extras
// are more members of the problem; an "error" among them replaces the code.
func (s *Server) internalError(w http.ResponseWriter, op string, err error, extras map[string]any) {
	body := map[string]any{"error": feedback.CodeInternal}
	for k, v := range extras {
		body[k] = v
	}
	writeProblem(w, http.StatusInternalServerError, problemTypeInternal, "Internal Error", s.hideError(op, err), body)
}

// gateUnavailable is a gate that could not decide, which refuses the call.
func (s *Server) gateUnavailable(code, op string, err error) *gateError {
	return &gateError{status: http.StatusInternalServerError, problemType: problemTypeInternal, title: "Internal Error",
		code: code, detail: s.hideError(op, err)}
}
