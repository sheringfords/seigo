package store

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestDetached(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gone, leave := context.WithCancel(ForOperators(t.Context()))
		leave()
		ctx, cancel := Detached(gone)
		defer cancel()
		if ctx.Err() != nil {
			t.Error("it ends with the caller")
		}
		if mark, _ := ctx.Value(operatorsKey{}).(bool); !mark {
			t.Error("it is not an operator's any more")
		}
		begun := time.Now()
		<-ctx.Done()
		if took := time.Since(begun); took != detachedFor {
			t.Errorf("it ended after %s", took)
		}
	})
}
