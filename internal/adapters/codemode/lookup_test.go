package codemode

import (
	"crypto/sha256"
	"fmt"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/adapters/effect"
)

// TestTokenLookup checks the token index against the executions: a token finds
// its own execution, and none once that was registered again or dropped.
func TestTokenLookup(t *testing.T) {
	g, err := New(nil, fmt.Sprintf("%032d", 0), nil)
	if err != nil {
		t.Fatal(err)
	}
	token := func(s string) [32]byte { return sha256.Sum256([]byte(s)) }
	add := func(id, tok string) {
		g.put(&execution{reg: Registration{ExecutionID: id, MaxCalls: 1, Allow: []Allow{{Target: "t", Tool: "x"}}},
			token: token(tok), expires: time.Now().Add(time.Hour), calls: map[int]*callRecord{}})
	}
	find := func(tok string) string {
		e, _, code, _ := g.admit(token(tok), callRequest{Seq: 1, Call: effect.Call{Target: "t", Tool: "x"}}, "d")
		if e == nil {
			return code
		}
		return e.reg.ExecutionID
	}
	for i := range 100 {
		add(fmt.Sprint("e", i), fmt.Sprint("t", i))
	}
	for i := range 100 {
		if got := find(fmt.Sprint("t", i)); got != fmt.Sprint("e", i) {
			t.Fatalf("t%d finds %s", i, got)
		}
	}
	add("e1", "again")
	g.drop("e2")
	for tok, want := range map[string]string{"again": "e1", "t1": "unauthorized", "t2": "unauthorized", "": "unauthorized", "t3": "e3"} {
		if got := find(tok); got != want {
			t.Errorf("%q finds %s, want %s", tok, got, want)
		}
	}
	if len(g.execs) != 99 || len(g.byToken) != 99 {
		t.Errorf("%d executions, %d tokens", len(g.execs), len(g.byToken))
	}
}

func BenchmarkAdmit(b *testing.B) {
	g, _ := New(nil, fmt.Sprintf("%032d", 0), nil)
	for i := range maxExecutions {
		g.put(&execution{reg: Registration{ExecutionID: fmt.Sprint(i), MaxCalls: 1, Allow: []Allow{{Target: "t", Tool: "x"}}},
			token: sha256.Sum256([]byte(fmt.Sprint(i))), expires: time.Now().Add(time.Hour), calls: map[int]*callRecord{}})
	}
	tok := sha256.Sum256([]byte("77"))
	for b.Loop() {
		if e, _, _, _ := g.admit(tok, callRequest{Seq: 1, Call: effect.Call{Target: "t", Tool: "x"}}, "d"); e == nil {
			b.Fatal("not found")
		}
	}
}
