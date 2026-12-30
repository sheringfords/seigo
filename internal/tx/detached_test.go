package tx

import (
	"context"
	"errors"
	"testing"

	"github.com/sheringfords/seigo/internal/store"
)

type whoseKey struct{}

// watchStore notes the contexts with which sagas are written.
type watchStore struct {
	store.Backend
	left   bool
	writes int
	bad    []string
}

func (s *watchStore) UpdateKVWithRuns(ctx context.Context, ns, key string, fn func(store.RunView, []byte, bool) ([]byte, error)) error {
	if s.left {
		s.writes++
		if ctx.Err() != nil {
			s.bad = append(s.bad, "it ended with the caller")
		}
		if _, ends := ctx.Deadline(); !ends {
			s.bad = append(s.bad, "it has no end")
		}
		if ctx.Value(whoseKey{}) == nil {
			s.bad = append(s.bad, "it is not the caller's")
		}
	}
	return s.Backend.UpdateKVWithRuns(ctx, ns, key, fn)
}

// What became of an inverse is written also when the caller left during it, for a
// limited time and with the values of the caller.
func TestOutcomeOfAnInverseIsWrittenInTime(t *testing.T) {
	for how, giveUp := range map[string]func(context.Context, *Coordinator, string, func(context.Context, Step) error) error{
		"compensate": func(ctx context.Context, c *Coordinator, id string, undo func(context.Context, Step) error) error {
			_, err := c.FailStepAndCompensate(ctx, id, "b", "x", undo)
			return err
		},
		"repair": func(ctx context.Context, c *Coordinator, id string, undo func(context.Context, Step) error) error {
			_, err := c.RepairStep(ctx, id, "b", "x", RepairOptions{Compensate: undo})
			return err
		},
	} {
		for end, said := range map[string]error{"applied": nil, "unknown": errors.New("no answer")} {
			t.Run(how+" "+end, func(t *testing.T) {
				st, err := store.Open(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				defer st.Close()
				watch := &watchStore{Backend: st}
				c := isolationSaga(t, watch, "tx")
				run := stepRun(t, st, "tx", store.StateVerified)
				if err := c.CommitStep(t.Context(), "tx", "b", run.ID); err != nil {
					t.Fatal(err)
				}
				ctx, leave := context.WithCancel(context.WithValue(t.Context(), whoseKey{}, true))
				defer leave()
				if err := giveUp(ctx, c, "tx", func(context.Context, Step) error {
					leave()
					watch.left = true
					return said
				}); err != nil {
					t.Fatal(err)
				}
				if watch.writes == 0 || len(watch.bad) > 0 {
					t.Errorf("%d writes: %v", watch.writes, watch.bad)
				}
				want := StepCompensated
				if said != nil {
					want = StepCompensationUncertain
				}
				if s, err := c.Get(t.Context(), "tx"); err != nil || s.Steps["b"].State != want {
					t.Errorf("%+v, %v, want %s", s, err, want)
				}
			})
		}
	}
}
