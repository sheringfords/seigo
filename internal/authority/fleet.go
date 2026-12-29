package authority

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/sheringfords/seigo/internal/store"
)

// A clean stop, and what may follow it.
//
// A server that stops after its last call has ended leaves the store as it was,
// so the next one can go on in the same incarnation, and leases, approval tokens
// and awakeables stay good. A database cannot prove by itself that it is the one
// that was left: a copy of it, made while it was stopped, says so too. So a stop
// writes one random word into the database and into the checkpoint outside of it,
// and a start keeps the incarnation in two cases only:
//
//   - Both words agree. The start takes the word out of the database and raises the
//     mark, so a copy from the time of the stop does not agree a second time.
//   - Other servers went on, and one that leads the store admits this one. It does
//     so only while its own checkpoint agrees with the database. A restored copy
//     has nobody to answer.
//
// The word is written only by the last server, because it says that nothing is
// spent after it. The list of servers is for that. A server that is missing from
// it, as after another one's new incarnation, puts itself on it again before it
// issues or spends anything. If it finds the word of a stop there, it begins a new
// incarnation instead: what is spent now would not be known to whoever has the
// word.

const (
	fleetKey = "servers"
	joinPoll = 100 * time.Millisecond
)

// joinWait is how long a start waits for the leader, which sweeps every 5 seconds.
var joinWait = 15 * time.Second

// ErrStopped is returned after Stop, and to commands while no server runs after a
// clean stop.
var ErrStopped = errors.New("the server has stopped, and until the next start no lease or approval token is good")

// fleet is what the servers of one store know about each other.
type fleet struct {
	// Servers have the store in use.
	Servers map[string]bool `json:"servers,omitempty"`
	// Asking are the servers that wait for a leader to admit them.
	Asking map[string]bool `json:"asking,omitempty"`
	// Leader is who began to lead last and has not stopped since.
	Leader string `json:"leader,omitempty"`
	// Stopped is the word of the last server that stopped, while none runs.
	Stopped string `json:"stopped,omitempty"`
}

func parseFleet(raw []byte, exists bool) (f fleet, err error) {
	if exists {
		if err := json.Unmarshal(raw, &f); err != nil {
			return f, fmt.Errorf("corrupt authority %s: %w", fleetKey, err)
		}
	}
	if f.Servers == nil {
		f.Servers = map[string]bool{}
	}
	if f.Asking == nil {
		f.Asking = map[string]bool{}
	}
	return f, nil
}

func (a *Authority) readFleet(ctx context.Context) (fleet, error) {
	raw, exists, err := a.be.GetKV(ctx, kvNamespace, fleetKey)
	if err != nil {
		return fleet{}, err
	}
	return parseFleet(raw, exists)
}

func (a *Authority) updateFleet(ctx context.Context, change func(*fleet) error) error {
	return a.be.UpdateKV(ctx, kvNamespace, fleetKey, func(raw []byte, exists bool) ([]byte, error) {
		f, err := parseFleet(raw, exists)
		if err != nil {
			return nil, err
		}
		if err := change(&f); err != nil {
			return nil, err
		}
		return json.Marshal(f)
	})
}

// others reports whether a server other than id has the store in use.
func (f *fleet) others(id string) bool {
	for s := range f.Servers {
		if s != id {
			return true
		}
	}
	return false
}

var errStopWord = errors.New("another server has stopped as the last one")

// present makes sure that this server is on the list, and in lead that it is named
// as the leader. The incarnation must be read before: a list that is emptied for a
// new incarnation is emptied first. It returns errStopWord if this server was
// taken for gone.
func (a *Authority) present(ctx context.Context, f fleet, lead bool) error {
	if f.Servers[a.id] && (!lead || f.Leader == a.id) {
		return nil
	}
	return a.updateFleet(ctx, func(f *fleet) error {
		if f.Stopped != "" {
			return errStopWord
		}
		f.Servers[a.id] = true
		if lead {
			f.Leader = a.id
		}
		return nil
	})
}

// resume keeps the incarnation in force if the last stop allows it, and reports
// whether it did. why says what stands against it.
func (a *Authority) resume(ctx context.Context, known *Checkpoint, life store.Life) (kept bool, why string, err error) {
	switch {
	case life.Number == 0:
		return false, "the first start", nil
	case a.path == "":
		return false, "without --authority-checkpoint a clean stop cannot be told from a restored copy", nil
	case known == nil || known.Stopped == "":
		return false, "the last stop of this server was not clean", nil
	}
	errNo := errors.New("no")
	err = a.updateFleet(ctx, func(f *fleet) error {
		if f.Stopped != known.Stopped || life != known.life(life) || f.others(a.id) {
			return errNo
		}
		f.Stopped, f.Leader, f.Servers = "", "", map[string]bool{a.id: true}
		return nil
	})
	if err == nil {
		return true, "", nil
	}
	if !errors.Is(err, errNo) {
		return false, "", err
	}
	return a.join(ctx)
}

// join asks the leader of the store to admit this server.
func (a *Authority) join(ctx context.Context) (admitted bool, why string, err error) {
	alone := false
	err = a.updateFleet(ctx, func(f *fleet) error {
		if alone = !f.others(a.id); alone {
			return nil
		}
		delete(f.Servers, a.id)
		f.Asking[a.id] = true
		return nil
	})
	if err != nil {
		return false, "", err
	}
	if alone {
		return false, "the database is not as this server left it", nil
	}
	for end := time.Now().Add(joinWait); time.Now().Before(end); {
		f, err := a.readFleet(ctx)
		if err != nil {
			return false, "", err
		}
		if f.Servers[a.id] {
			return true, "", nil
		}
		select {
		case <-ctx.Done():
			return false, "", ctx.Err()
		case <-time.After(joinPoll):
		}
	}
	return false, "other servers are on record, but none that leads the store answered", nil
}

// admit puts the servers that ask on the list. Only a leader calls it, right after
// it has found the database level with its own checkpoint.
func (a *Authority) admit(ctx context.Context) error {
	return a.updateFleet(ctx, func(f *fleet) error {
		for id := range f.Asking {
			f.Servers[id] = true
		}
		f.Asking = nil
		return nil
	})
}

// Stop ends the use of the store by this server. It must be called after
// everything that issues or spends has ended, and not at all if that is in doubt:
// then the next start begins a new incarnation. Afterwards this Authority answers
// ErrStopped.
func (a *Authority) Stop(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.own.Number == 0 || a.stopped {
		return nil
	}
	if _, err := a.current(ctx); err != nil {
		return err
	}
	a.stopped = true
	word, err := "", error(nil)
	if a.path != "" {
		if err = a.level(ctx); err != nil {
			return err
		}
		if word, err = store.NewLifeNonce(); err != nil {
			return err
		}
		if a.mark, err = a.raise(ctx, a.mark+1); err != nil {
			return err
		}
	}
	err = a.updateFleet(ctx, func(f *fleet) error {
		if f.Stopped != "" {
			return errStopWord // taken for gone, and somebody else was the last
		}
		delete(f.Servers, a.id)
		if f.Leader == a.id {
			f.Leader = ""
		}
		if len(f.Servers) == 0 {
			f.Stopped = word
		}
		return nil
	})
	if err != nil || a.path == "" {
		return err
	}
	return a.writeStopped(word)
}
