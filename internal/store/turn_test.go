package store

import (
	"context"
	"testing"
	"time"
)

// The wait is the one of a transaction: it lasts as long as another one writes.
func TestWaitForTurn(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const busy = 100 * time.Millisecond
	writing := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- st.UpdateKV(context.Background(), "n", "k", func([]byte, bool) ([]byte, error) {
			close(writing)
			time.Sleep(busy)
			return []byte(`1`), nil
		})
	}()
	<-writing
	if d, err := st.WaitForTurn(t.Context()); err != nil || d < busy/2 {
		t.Errorf("waited %s beside a transaction of %s: %v", d, busy, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
