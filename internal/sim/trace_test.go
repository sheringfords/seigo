package sim

import (
	"context"
	"errors"
	"testing"

	"github.com/sheringfords/seigo/internal/store"
)

// readFailBackend fails every read with err. observe needs nothing else.
type readFailBackend struct {
	store.Backend
	err error
}

func (b readFailBackend) GetRunByID(context.Context, string) (*store.RunRecord, error) {
	return nil, b.err
}

// A state the recorder could not read back makes the trace unusable; a run
// that a failed operation never created does not.
func TestTransitionRecorderReportsReadErrors(t *testing.T) {
	ioErr := errors.New("disk I/O error")
	for _, c := range []struct {
		name        string
		read, opErr error
		want        bool
	}{
		{"read fails after a committed write", ioErr, nil, true},
		{"read fails after a failed write", ioErr, errors.New("op failed"), true},
		{"committed run is missing", store.ErrNotFound, nil, true},
		{"failed write created nothing", store.ErrNotFound, errors.New("op failed"), false},
	} {
		rec := NewTransitionRecorder()
		b := &recordingBackend{Backend: readFailBackend{err: c.read}, rec: rec}
		b.observe(context.Background(), "run_x", "op", c.opErr)
		if err := rec.Err(); (err != nil) != c.want || (c.want && !errors.Is(err, c.read)) {
			t.Errorf("%s: Err() = %v", c.name, err)
		}
	}
}
