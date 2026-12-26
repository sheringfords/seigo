package server

import (
	"fmt"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/shadow"
)

// A steward promotes what they looked at. The author can verify another
// candidate in between.
func TestPromoteOnlyWhatWasSeen(t *testing.T) {
	w := newShadowWorld(t)
	before := w.production()
	id, _ := w.create("support")
	verified := func(column string) string {
		t.Helper()
		body := fmt.Sprintf(`{"changes":[{"name":"1.sql","sql":"ALTER TABLE invoices ADD COLUMN %s TEXT;"}]}`, column)
		w.want(w.do("agent", "PUT", "/v1/shadow/sessions/"+id+"/changes", body), 200, "")
		return w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified).Sess.Witness.Signature
	}
	first := verified("harmless")
	second := verified("surprise")
	promote := func(seen string) shadowReply {
		return w.do("steward", "POST", "/v1/shadow/sessions/"+id+"/promote", "", "X-Seigo-Seen-Witness", seen)
	}
	if r := promote(first); r.code != 409 || !strings.Contains(string(r.raw), "session_changed") {
		t.Fatalf("%d %s", r.code, r.raw)
	}
	w.unchanged(before)
	w.want(w.do("steward", "GET", "/v1/shadow/sessions/"+id, ""), 200, shadow.StateVerified) // nothing is lost
	w.want(promote(second), 200, shadow.StatePromoted)
	w.want(promote(second), 200, shadow.StatePromoted)
}
