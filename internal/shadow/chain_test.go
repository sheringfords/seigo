package shadow

import (
	"crypto/ed25519"
	crand "crypto/rand"
	"errors"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/store"
)

// chainPair is a manager on a real store, and a worker that signs for it.
func chainPair(t *testing.T) (*Manager, *Worker) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	_, key, err := ed25519.GenerateKey(crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k := &Worker{ID: "w", Incarnation: 1, Key: key, Log: io.Discard}
	if err := k.OpenChain(filepath.Join(t.TempDir(), "chain")); err != nil {
		t.Fatal(err)
	}
	return &Manager{Options: Options{Store: st, Now: time.Now}}, k
}

func attest(t *testing.T, k *Worker) *Attestation {
	t.Helper()
	a := &Attestation{Schema: attestationSchema, WorkerID: k.ID, Incarnation: k.Incarnation, OrderDigest: randomHex(8)}
	if err := k.sign(a); err != nil {
		t.Fatal(err)
	}
	return a
}

// copyWorker is what a snapshot of the machine gives: the key and the chain.
func copyWorker(t *testing.T, k *Worker) *Worker {
	t.Helper()
	raw, err := os.ReadFile(k.chainFile)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "chain")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	c := &Worker{ID: k.ID, Incarnation: k.Incarnation, Key: k.Key, Log: io.Discard}
	if err := c.OpenChain(file); err != nil {
		t.Fatal(err)
	}
	return c
}

// Whatever answers are lost, late, or cut short by a restart, one verifier is
// never taken for two. Then it is copied, and the copy and the original are
// told apart as soon as both have answered, whoever answers first.
func TestChainSeesCopiesAndNothingElse(t *testing.T) {
	for seed := range int64(40) {
		r := rand.New(rand.NewSource(seed))
		m, k := chainPair(t)
		var late []*Attestation
		lost := 0
		deliver := func(a *Attestation) {
			t.Helper()
			if err := m.followChain(t.Context(), a); err != nil {
				t.Fatalf("seed %d, attestation %d of an honest verifier: %v", seed, a.ChainSeq, err)
			}
		}
		for range 60 {
			switch a := attest(t, k); r.Intn(5) {
			case 0:
				lost++
			case 1:
				late = append(late, a)
			default:
				deliver(a)
			}
			if len(late) > 0 && r.Intn(3) == 0 {
				i := r.Intn(len(late))
				deliver(late[i])
				late = append(late[:i], late[i+1:]...)
			}
			if r.Intn(10) == 0 { // a restart
				if err := k.OpenChain(k.chainFile); err != nil {
					t.Fatal(err)
				}
			}
		}
		if lost == 0 {
			t.Fatal("nothing was lost; the test is too weak")
		}

		clone := copyWorker(t, k)
		first, second := k, clone
		if r.Intn(2) == 0 {
			first, second = clone, k
		}
		for range 1 + r.Intn(3) {
			deliver(attest(t, first))
		}
		for range r.Intn(6) { // it can also be ahead of the other by now
			attest(t, second)
		}
		if err := m.followChain(t.Context(), attest(t, second)); !errors.Is(err, errFork) {
			t.Fatalf("seed %d: the second of two copies: %v", seed, err)
		}
		// Nobody can say which of them is genuine.
		for _, w := range []*Worker{first, second} {
			if err := m.followChain(t.Context(), attest(t, w)); !errors.Is(err, errFork) {
				t.Fatalf("seed %d: believed after the fork: %v", seed, err)
			}
		}
		if m.checkFork(t.Context(), "w", 1) == nil || m.checkFork(t.Context(), "w", 2) != nil {
			t.Fatal("the fork is not on record, or not of incarnation 1 alone")
		}
		// Enrolled again, one of them goes on.
		again := &Worker{ID: "w", Incarnation: 2, Key: k.Key, Log: io.Discard}
		if err := again.OpenChain(k.chainFile); err != nil {
			t.Fatal(err)
		}
		deliver(attest(t, again))
		if err := m.followChain(t.Context(), attest(t, clone)); err == nil {
			t.Fatal("the old incarnation was believed")
		}
	}
}

// Whoever has the key but not the chain cannot continue it.
func TestChainRefusesOtherHistories(t *testing.T) {
	m, k := chainPair(t)
	for range 3 {
		if err := m.followChain(t.Context(), attest(t, k)); err != nil {
			t.Fatal(err)
		}
	}
	for name, make := range map[string]func() *Attestation{
		"starts over": func() *Attestation { return attest(t, &Worker{ID: "w", Incarnation: 1, Key: k.Key}) },
		"guesses the number": func() *Attestation {
			return attest(t, &Worker{ID: "w", Incarnation: 1, Key: k.Key, chain: chainState{Seq: 3, Head: must(digest("x", "x"))}})
		},
		"explains it with answers that never were": func() *Attestation {
			return attest(t, &Worker{ID: "w", Incarnation: 1, Key: k.Key, chain: chainState{Seq: 5, Head: must(digest("x", "x")), Recent: []string{"a", "b", "c"}}})
		},
	} {
		raw, _, err := m.Store.GetKV(t.Context(), chainNamespace, "w")
		if err != nil {
			t.Fatal(err)
		}
		if err := m.followChain(t.Context(), make()); !errors.Is(err, errFork) {
			t.Errorf("%s: %v", name, err)
		}
		if err := m.Store.UpdateKV(t.Context(), chainNamespace, "w", func([]byte, bool) ([]byte, error) { return raw, nil }); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.followChain(t.Context(), &Attestation{WorkerID: "w", Incarnation: 1}); err == nil {
		t.Error("an attestation without a chain was accepted")
	}
	// More lost answers than it lists: refused, but no proof of a copy.
	for range maxRecent + 1 {
		attest(t, k)
	}
	if err := m.followChain(t.Context(), attest(t, k)); !errors.Is(err, errGap) || m.checkFork(t.Context(), "w", 1) != nil {
		t.Errorf("%v", err)
	}
}

// A worker that cannot store its chain signs nothing.
func TestChainIsStoredBeforeSigning(t *testing.T) {
	_, k := chainPair(t)
	attest(t, k)
	file := k.chainFile
	k.chainFile = filepath.Join(t.TempDir(), "gone", "chain")
	a := &Attestation{}
	if err := k.sign(a); err == nil || a.Signature != "" {
		t.Fatalf("signed without storing: %v", err)
	}
	k.chainFile = file
	if a := attest(t, k); a.ChainSeq != 2 {
		t.Fatalf("number %d after a failed one", a.ChainSeq)
	}
	for name, other := range map[string]*Worker{"another worker": {ID: "x", Incarnation: 1}, "an older incarnation": {ID: "w", Incarnation: 0}} {
		if err := other.OpenChain(file); err == nil {
			t.Errorf("%s took over the chain", name)
		}
	}
	if err := os.WriteFile(file, []byte(strings.Repeat("x", 10)+strconv.Itoa(1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := k.OpenChain(file); err == nil {
		t.Error("an unreadable chain was replaced")
	}
}
