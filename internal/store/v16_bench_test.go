package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func eachBenchBackend(b *testing.B, bench func(b *testing.B, st Backend)) {
	b.Run("sqlite", func(b *testing.B) {
		st, err := Open(b.TempDir())
		if err != nil {
			b.Fatal(err)
		}
		defer st.Close()
		bench(b, st)
	})
	b.Run("postgres", func(b *testing.B) {
		st, err := OpenPostgres(context.Background(), TestPostgres(b))
		if err != nil {
			b.Fatal(err)
		}
		defer st.Close()
		bench(b, st)
	})
}

// BenchmarkShadowHistory measures one step of a session that has a long history.
// "one-value" is how it was stored before migration v16: all of it is read and
// written again. "count" is the check of the limits beside many other sessions.
func BenchmarkShadowHistory(b *testing.B) {
	const event = `{"seq":1,"summary":"%s","event_hash":"h"}`
	raw := fmt.Sprintf(event, strings.Repeat("x", 600)) // about the size of a signed one
	eachBenchBackend(b, func(b *testing.B, st Backend) {
		ctx, sessions := context.Background(), st.(ShadowSessionStore)
		for _, n := range []int{10, 1000, 10000} {
			id := fmt.Sprint("history-", n)
			events := make([]ShadowEvent, n)
			for i := range events {
				events[i] = ShadowEvent{JSON: raw, Hash: "h"}
			}
			if err := sessions.CreateShadowSession(ctx, shadowRow(id, "t", "a"), events, ShadowLimits{}); err != nil {
				b.Fatal(err)
			}
			b.Run(fmt.Sprintf("step/events=%d", n), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if err := sessions.UpdateShadowSession(ctx, id, false, func(s ShadowSession) (ShadowSession, []ShadowEvent, error) {
						return s, []ShadowEvent{{raw, "h"}}, nil
					}); err != nil {
						b.Fatal(err)
					}
				}
			})
			b.Run(fmt.Sprintf("one-value/events=%d", n), func(b *testing.B) {
				one := struct{ Events []json.RawMessage }{}
				for range n {
					one.Events = append(one.Events, json.RawMessage(raw))
				}
				b.ReportAllocs()
				for b.Loop() {
					if err := st.UpdateKV(ctx, "bench", id, func(cur []byte, exists bool) ([]byte, error) {
						if exists {
							one.Events = one.Events[:0]
							if err := json.Unmarshal(cur, &one); err != nil {
								return nil, err
							}
						}
						one.Events = append(one.Events, json.RawMessage(raw))
						return json.Marshal(one)
					}); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
		made := 0
		for _, n := range []int{100, 2000} {
			for ; made < n; made++ {
				s := shadowRow(fmt.Sprint("other-", made), "t", fmt.Sprint("agent-", made%50))
				s.Live = made%10 == 0
				if err := sessions.CreateShadowSession(ctx, s, nil, ShadowLimits{}); err != nil {
					b.Fatal(err)
				}
			}
			tenant, agent := "t", "agent-7"
			b.Run(fmt.Sprintf("list/sessions=%d", n), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if _, err := sessions.ListShadowSessions(ctx, ShadowSessionFilter{Tenant: &tenant, CreatedBy: &agent}); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	})
}
