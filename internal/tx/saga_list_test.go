package tx

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/store"
)

type failingListKVBackend struct {
	store.Backend
	listErr error
}

func (f failingListKVBackend) ListKV(ctx context.Context, namespace string) (map[string][]byte, error) {
	if namespace == kvNamespace && f.listErr != nil {
		return nil, f.listErr
	}
	return f.Backend.ListKV(ctx, namespace)
}

func TestSagaListPropagatesReadAndDecodeErrors(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	sentinel := errors.New("kv storage offline")
	failingCoord := NewCoordinatorWithBackend(nil, failingListKVBackend{Backend: st, listErr: sentinel})
	if sagas, err := failingCoord.List(t.Context()); !errors.Is(err, sentinel) || sagas != nil {
		t.Fatalf("failing ListKV: got sagas=%v err=%v, want %v", sagas, err, sentinel)
	}

	if err := st.UpdateKV(context.Background(), kvNamespace, "tx-bad", func([]byte, bool) ([]byte, error) {
		return []byte("{corrupt"), nil
	}); err != nil {
		t.Fatal(err)
	}
	coord := NewCoordinatorWithBackend(nil, st)
	if sagas, err := coord.List(t.Context()); err == nil || !strings.Contains(err.Error(), "tx-bad") || sagas != nil {
		t.Fatalf("corrupt saga JSON: got sagas=%v err=%v", sagas, err)
	}

	// ListFiltered skips decoding records rejected by accept.
	if _, err := coord.Begin(t.Context(), "tx-good"); err != nil {
		t.Fatal(err)
	}
	filtered, err := coord.ListFiltered(t.Context(), func(txID string) bool { return txID != "tx-bad" })
	if err != nil || len(filtered) != 1 || filtered[0].TxID != "tx-good" {
		t.Fatalf("ListFiltered skipping corrupt row: got sagas=%v err=%v", filtered, err)
	}
}
