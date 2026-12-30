package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

// One dispatch is charged once, however often and by however many it is reserved,
// and its call comes back only when nobody can send it any more.
func TestLeaseHoldIsChargedOnce(t *testing.T) {
	const now, later = "2026-01-01T00:00:00Z", "2099-01-01T00:00:00Z"
	type step struct {
		do    string // reserve, spend, refund
		hold  LeaseHold
		used  int
		error error
	}
	a, b := LeaseHold{"run-1/1", "a"}, LeaseHold{"run-1/1", "b"}
	next := LeaseHold{"run-1/2", "a"}
	cases := map[string][]step{
		"reserved again":               {{"reserve", a, 1, nil}, {"reserve", a, 1, nil}, {"refund", a, 0, nil}, {"refund", a, 0, nil}},
		"two compete, one gives up":    {{"reserve", a, 1, nil}, {"reserve", b, 1, nil}, {"refund", b, 1, nil}, {"spend", a, 1, nil}},
		"both give up":                 {{"reserve", a, 1, nil}, {"reserve", b, 1, nil}, {"refund", b, 1, nil}, {"refund", a, 0, nil}},
		"spent before the other quits": {{"reserve", a, 1, nil}, {"reserve", b, 1, nil}, {"spend", a, 1, nil}, {"refund", b, 1, nil}, {"refund", a, 1, nil}},
		"the next dispatch":            {{"reserve", a, 1, nil}, {"spend", a, 1, nil}, {"reserve", next, 2, nil}, {"refund", next, 1, nil}},
		"who gave up spends nothing":   {{"reserve", a, 1, nil}, {"reserve", b, 1, nil}, {"refund", b, 1, nil}, {"spend", b, 1, nil}, {"refund", a, 0, nil}},
		"no call left":                 {{"reserve", a, 1, nil}, {"reserve", next, 2, nil}, {"reserve", LeaseHold{"run-2/1", "c"}, 2, ErrLeaseExhausted}, {"reserve", b, 2, nil}},
	}
	OnEachTestBackend(t, func(t *testing.T, open func() Backend) {
		ctx := context.Background()
		be := open().(interface {
			Backend
			RelationalStore
		})
		for name, steps := range cases {
			for _, id := range []string{name + "/root", name + "/leaf"} {
				if err := be.InsertLease(ctx, LeaseRow{LeaseID: id, LeaseJSON: "{}", MaxCalls: 2, ExpiresAt: later, UpdatedAt: now}); err != nil {
					t.Fatal(err)
				}
			}
			for i, s := range steps {
				hold := LeaseHold{name + s.hold.Key, s.hold.Holder}
				var err error
				if s.do == "reserve" {
					err = be.ReserveLeaseCall(ctx, hold, LeaseCharge{LeaseID: name + "/leaf", AncestorIDs: []string{name + "/root"}}, now)
				} else {
					err = be.SettleLeaseCall(ctx, hold, s.do == "spend", now)
				}
				if !errors.Is(err, s.error) {
					t.Fatalf("%s: step %d: %v", name, i, err)
				}
				for _, id := range []string{name + "/root", name + "/leaf"} {
					if row, _, err := be.GetLease(ctx, id); err != nil || row.UsedCalls != s.used {
						t.Fatalf("%s: step %d (%s): %s has %d used calls, want %d (%v)", name, i, s.do, id, row.UsedCalls, s.used, err)
					}
				}
			}
		}
		// A lease that was revoked in the meantime stops the ones that come later.
		if err := be.ReserveLeaseCall(ctx, LeaseHold{"r", "a"}, LeaseCharge{LeaseID: "both give up/leaf"}, now); err != nil {
			t.Fatal(err)
		}
		if _, err := be.RevokeLease(ctx, "both give up/leaf", now); err != nil {
			t.Fatal(err)
		}
		if err := be.ReserveLeaseCall(ctx, LeaseHold{"r", "b"}, LeaseCharge{LeaseID: "both give up/leaf"}, now); !errors.Is(err, ErrLeaseRevoked) {
			t.Fatal(err)
		}
		if err := be.ReserveLeaseCall(ctx, LeaseHold{Key: "r"}, LeaseCharge{LeaseID: "x"}, now); !errors.Is(err, errNoHold) {
			t.Fatal(err)
		}
		// A charge that nobody settles is forgotten and stays spent.
		if held, _ := be.ListKV(ctx, leaseHolds); len(held) == 0 {
			t.Fatal("no charge is open")
		}
		at, _ := time.Parse(time.RFC3339, now)
		if _, err := be.PruneExpiredLeases(ctx, at.Add(staleHold-time.Hour).Format(time.RFC3339)); err != nil {
			t.Fatal(err)
		}
		if held, _ := be.ListKV(ctx, leaseHolds); len(held) == 0 {
			t.Fatal("a charge was forgotten too early")
		}
		if _, err := be.PruneExpiredLeases(ctx, at.Add(staleHold+time.Hour).Format(time.RFC3339)); err != nil {
			t.Fatal(err)
		}
		if held, _ := be.ListKV(ctx, leaseHolds); len(held) != 0 {
			t.Fatalf("%d charges are never forgotten", len(held))
		}
	})
}
