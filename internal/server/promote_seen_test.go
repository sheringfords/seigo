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
	// Without a word about what was looked at, nothing starts.
	for _, seen := range []string{"", " ", " \t "} {
		if r := promote(seen); r.code != 428 || r.Err != "witness_required" {
			t.Fatalf("seen %q: %d %s", seen, r.code, r.raw)
		}
	}
	if r := w.do("steward", "POST", "/v1/shadow/sessions/"+id+"/promote", ""); r.code != 428 {
		t.Fatalf("no header: %d %s", r.code, r.raw)
	}
	if r := promote(first); r.code != 409 || !strings.Contains(string(r.raw), "session_changed") {
		t.Fatalf("%d %s", r.code, r.raw)
	}
	w.unchanged(before)
	w.want(w.do("steward", "GET", "/v1/shadow/sessions/"+id, ""), 200, shadow.StateVerified) // nothing is lost
	w.want(promote(second), 200, shadow.StatePromoted)
	w.want(promote(second), 200, shadow.StatePromoted)
	w.want(promote(""), 200, shadow.StatePromoted) // a repetition starts nothing
}

// A promotion that started keeps its witness. Continuing it after a crash needs
// no second look, but it cannot become the promotion of something else. The
// crash comes before production changed, when only the claim is recorded.
func TestPromotionContinuesWithoutSeenWitness(t *testing.T) {
	w := newShadowWorld(t)
	id := w.ready()
	before := w.production()
	promote := func(seen string) shadowReply {
		return w.do("steward", "POST", "/v1/shadow/sessions/"+id+"/promote", "", "X-Seigo-Seen-Witness", seen)
	}
	if r := promote("other"); r.code != 409 || w.session(id).State != shadow.StateVerified {
		t.Fatalf("a refused look started the promotion: %d %s", r.code, r.raw)
	}
	w.srv.shadow.TestCrash = func(s string) bool { return s == "before-code" }
	w.want(promote(w.session(id).Witness.Signature), 500, "")
	w.srv.shadow.TestCrash = nil
	w.later()
	if s := w.session(id); s.State != shadow.StatePromoting {
		t.Fatalf("it is %s", s.State)
	}
	if r := promote("other"); r.code != 409 || r.Err != "session_changed" {
		t.Fatalf("%d %s", r.code, r.raw)
	}
	w.promoted(before, promote(""))
}
