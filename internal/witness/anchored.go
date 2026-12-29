package witness

import (
	"crypto/ed25519"

	"github.com/sheringfords/seigo/internal/proof"
)

// VerifyAnchored verifies a witness of a run, and that an anchor log has its events.
// The epoch is the last one that has an event of it.
//
// A witness names the events by hash and does not have them, so whoever has the
// signing key could put a true hash beside a false event. The proof bundle b has the
// events, and must fit both the witness and the log. What the witness says about the
// inputs, the target and the policy still rests on the signature alone.
//
// The events of shadow sessions are not in the log.
func VerifyAnchored(data []byte, pins map[string]ed25519.PublicKey, b proof.Bundle, keys *proof.Keyring, anchored *proof.Anchored) (r *Result, epoch uint64, err error) {
	if r, err = Verify(data, pins); err != nil {
		return nil, 0, err
	}
	if !r.Trusted {
		return nil, 0, fail("not_trusted", "no pinned key signed the witness")
	}
	if _, err := keys.VerifyBundle(b, anchored); err != nil {
		return nil, 0, fail("anchor", "the proof bundle: %v", err)
	}
	w, err := predicate(data)
	if err != nil {
		return nil, 0, err
	}
	o := object{m: w, name: "witness"}
	events := o.object("execution").list("events")
	if r.RunID != b.Run.RunID || len(events) != len(b.Events) {
		return nil, 0, fail("anchor", "the proof bundle is about another run, or has more or fewer events")
	}
	var hashes []string
	for i, v := range events {
		want := b.Events[i]
		ev := asObject("event", v)
		src := ev.object("detail").object("source")
		if ev.str("type") != want.EventType || ev.str("at") != want.TimestampUTC ||
			src.str("type") != want.EventType || src.str("hash") != want.EventHash || src.str("key_id") != want.KeyID {
			return nil, 0, fail("anchor", "event %d is not that of the proof bundle", i)
		}
		hashes = append(hashes, want.EventHash)
	}
	if epoch, err = anchored.Require(hashes); err != nil {
		return nil, 0, fail("anchor", "%v", err)
	}
	return r, epoch, nil
}
