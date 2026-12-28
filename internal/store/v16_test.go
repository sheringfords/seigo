package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
)

func shadowRow(id, tenant, by string) ShadowSession {
	return ShadowSession{ID: id, Tenant: tenant, CreatedBy: by, App: "app", State: "OPEN", Live: true,
		CreatedAt: "2026-01-01T00:00:00Z", UpdatedAt: "2026-01-01T00:00:00Z", Body: `{"id":"` + id + `"}`}
}

func shadowEvents(from, n int) (out []ShadowEvent) {
	for i := range n {
		out = append(out, ShadowEvent{JSON: fmt.Sprintf(`{"seq":%d}`, from+i), Hash: fmt.Sprintf("h%d", from+i)})
	}
	return out
}

func ids(list []ShadowSession) string {
	var out []string
	for _, s := range list {
		out = append(out, s.ID)
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

// A session and its events change together, events are only added, and the two
// ends of the chain agree whatever fails.
func TestShadowSessionEventsAreAppendOnly(t *testing.T) {
	OnEachTestBackend(t, func(t *testing.T, open func() Backend) {
		ctx := context.Background()
		st := open().(ShadowSessionStore)
		if err := st.CreateShadowSession(ctx, shadowRow("s", "t", "a"), shadowEvents(1, 2), ShadowLimits{}); err != nil {
			t.Fatal(err)
		}
		if err := st.CreateShadowSession(ctx, shadowRow("s", "t", "a"), shadowEvents(1, 1), ShadowLimits{}); !errors.Is(err, ErrShadowSessionExists) {
			t.Fatalf("the same ID twice: %v", err)
		}
		add := func(n int, fail error) error {
			return st.UpdateShadowSession(ctx, "s", false, func(cur ShadowSession) (ShadowSession, []ShadowEvent, error) {
				cur.State = fmt.Sprintf("after %d", cur.Events+n)
				return cur, shadowEvents(cur.Events+1, n), fail
			})
		}
		broken := errors.New("no")
		if err := add(3, broken); !errors.Is(err, broken) {
			t.Fatal(err)
		}
		if err := errors.Join(add(1, nil), add(0, nil)); err != nil {
			t.Fatal(err)
		}
		// Many at once: none is lost and none forks the chain.
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				if err := add(2, nil); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		got, err := open().(ShadowSessionStore).GetShadowSession(ctx, "s", true)
		if err != nil {
			t.Fatal(err)
		}
		var want []string
		for _, ev := range shadowEvents(1, 19) {
			want = append(want, ev.JSON)
		}
		if got.Events != 19 || got.Head != "h19" || got.State != "after 19" || !slices.Equal(got.History, want) {
			t.Fatalf("session = %+v", got)
		}
		if err := st.UpdateShadowSession(ctx, "none", false, func(cur ShadowSession) (ShadowSession, []ShadowEvent, error) { return cur, nil, nil }); !errors.Is(err, ErrNotFound) {
			t.Fatalf("a session that is not there: %v", err)
		}
		// The history is what the row says that it is.
		if err := st.UpdateShadowSession(ctx, "s", true, func(cur ShadowSession) (ShadowSession, []ShadowEvent, error) {
			if !slices.Equal(cur.History, want) {
				t.Errorf("history in a change: %v", cur.History)
			}
			cur.Detail = `{"changes":[1]}`
			return cur, nil, nil
		}); err != nil {
			t.Fatal(err)
		}
		if got, _ := st.GetShadowSession(ctx, "s", false); got.History != nil || got.Detail != `{"changes":[1]}` {
			t.Fatalf("session = %+v", got)
		}
	})
}

func TestShadowSessionLimitsAndLists(t *testing.T) {
	OnEachTestBackend(t, func(t *testing.T, open func() Backend) {
		ctx := context.Background()
		stores := []ShadowSessionStore{open().(ShadowSessionStore), open().(ShadowSessionStore)} // two servers
		limits := ShadowLimits{PerPrincipal: 3, PerTenant: 5, Total: 6}
		burst := func(tenant, by string, want int, scope string) {
			t.Helper()
			var mu sync.Mutex
			var wg sync.WaitGroup
			got := 0
			for i := range 10 {
				wg.Go(func() {
					err := stores[i%2].CreateShadowSession(ctx, shadowRow(fmt.Sprintf("%s-%s-%d", tenant, by, i), tenant, by), nil, limits)
					mu.Lock()
					defer mu.Unlock()
					var full *ShadowLimitError
					if err == nil {
						got++
					} else if !errors.As(err, &full) || full.Scope != scope {
						t.Errorf("%s/%s: %v, want limit of %s", tenant, by, err, scope)
					}
				})
			}
			wg.Wait()
			if got != want {
				t.Fatalf("%s/%s got %d, want %d", tenant, by, got, want)
			}
		}
		burst("t", "a", 3, "principal")
		burst("t", "b", 2, "tenant")
		burst("u", "a", 1, "total")

		st := stores[0]
		list := func(f ShadowSessionFilter) []ShadowSession {
			t.Helper()
			out, err := st.ListShadowSessions(ctx, f)
			if err != nil {
				t.Fatal(err)
			}
			return out
		}
		tenantT, tenantU, a, nobody := "t", "u", "a", ""
		if n := len(list(ShadowSessionFilter{})); n != 6 {
			t.Fatalf("%d sessions", n)
		}
		for _, s := range list(ShadowSessionFilter{Tenant: &tenantT, CreatedBy: &a}) {
			if s.Tenant != "t" || s.CreatedBy != "a" {
				t.Fatalf("a session of %s/%s", s.Tenant, s.CreatedBy)
			}
		}
		if n := len(list(ShadowSessionFilter{Tenant: &nobody})) + len(list(ShadowSessionFilter{CreatedBy: &nobody})); n != 0 {
			t.Fatalf("nobody sees %d sessions", n)
		}
		mine := list(ShadowSessionFilter{Tenant: &tenantU})
		if len(mine) != 1 {
			t.Fatalf("tenant u has %d", len(mine))
		}
		// A session that is cleaned up gives its place back, one that is only finished does not.
		change := func(id string, fn func(*ShadowSession)) {
			t.Helper()
			if err := st.UpdateShadowSession(ctx, id, false, func(cur ShadowSession) (ShadowSession, []ShadowEvent, error) { fn(&cur); return cur, nil, nil }); err != nil {
				t.Fatal(err)
			}
		}
		change(mine[0].ID, func(s *ShadowSession) { s.State, s.PromotedAt = "PROMOTED", "2026-02-01T00:00:00Z" })
		if err := st.CreateShadowSession(ctx, shadowRow("more", "u", "a"), nil, limits); err == nil {
			t.Fatal("a session that still has its copies gave its place back")
		}
		change(mine[0].ID, func(s *ShadowSession) { s.Live = false })
		pushed := shadowRow("more", "u", "a")
		pushed.Branch = "feature"
		if err := st.CreateShadowSession(ctx, pushed, nil, limits); err != nil {
			t.Fatal(err)
		}
		pushed.ID = "again"
		var full *ShadowLimitError
		if err := st.CreateShadowSession(ctx, pushed, nil, ShadowLimits{}); !errors.As(err, &full) || full.Scope != "branch" {
			t.Fatalf("two sessions for one branch: %v", err)
		}
		if got := ids(list(ShadowSessionFilter{Tenant: &tenantU, CreatedBy: &a, App: "app", Pushed: true})); got != "more" {
			t.Fatalf("pushed: %s", got)
		}
		if at, err := st.ShadowPromotions(ctx, "u", "app"); err != nil || len(at) != 1 || at[0] != "2026-02-01T00:00:00Z" {
			t.Fatalf("promotions: %v %v", at, err)
		}
		if at, _ := st.ShadowPromotions(ctx, "t", "app"); len(at) != 0 {
			t.Fatalf("promotions of another tenant: %v", at)
		}
	})
}

// The upgrade keeps every value of a session, and every byte of its events: they
// are signed. A session that cannot be read stays what it was and stops nothing.
func TestShadowSessionsMoveToTheirTables(t *testing.T) {
	event := func(i int) string {
		return fmt.Sprintf(`{"seq":%d,"details":{"z":1.0,"a":1e2,"big":12345678901234567890,"text":"\u003cb\u003e \u2028 \u0000"},"event_hash":"h%d"}`, i, i)
	}
	const evidence = `{"qa":{"note":"<a>","n":1.50}}`
	session := func(id, extra string) string {
		return `{"id":"` + id + `","app":"app","tenant":"t","created_by":"a","evidence":` + evidence + `,"changes":[{"name":"x"}],"last_verification":{"ok":true},` + extra +
			`"events":[` + event(1) + `,` + event(2) + `],"created_at":"c","updated_at":"u"}`
	}
	eachMigrationDB(t, func(t *testing.T, db migrationDB) {
		put := func(ns, id, raw string) {
			t.Helper()
			if err := db.exec(`INSERT INTO kv_state(namespace, key, value_json, updated_at) VALUES ('` + ns + `', '` + id + `', '` + raw + `', 'x')`); err != nil {
				t.Fatal(err)
			}
		}
		for _, q := range []string{`DROP TABLE shadow_session_events`, `DROP TABLE shadow_sessions`, `DELETE FROM schema_migrations WHERE version = 16`} {
			if err := db.exec(q); err != nil {
				t.Fatal(err)
			}
		}
		put("shadow_sessions", "open", session("open", `"state":"OPEN","branch":"b","git_remote":true,"cleaned_up":false,`))
		put("shadow_sessions", "done", session("done", `"state":"PROMOTED","branch":"b","git_remote":true,"cleaned_up":true,"receipt":{"promoted_at":"p"},`))
		put("shadow_sessions", "gone", session("gone", `"state":"DISCARDED","cleaned_up":false,"receipt":null,`))
		put("shadow_sessions", "bad", `{"id":`)
		put("shadow_quota", "live", `{}`)
		put("shadow_other", "keep", `{}`)
		_ = db.b.Close()
		b, err := db.reopen()
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()
		st, ctx := b.(ShadowSessionStore), context.Background()
		for id, want := range map[string]ShadowSession{
			"open": {State: "OPEN", Branch: "b", Live: true},
			"done": {State: "PROMOTED", PromotedAt: "p"},
			"gone": {State: "DISCARDED", Live: true},
		} {
			got, err := st.GetShadowSession(ctx, id, true)
			if err != nil {
				t.Fatal(err)
			}
			if got.State != want.State || got.Branch != want.Branch || got.Live != want.Live || got.PromotedAt != want.PromotedAt ||
				got.Tenant != "t" || got.CreatedBy != "a" || got.App != "app" || got.CreatedAt != "c" || got.UpdatedAt != "u" || got.Events != 2 || got.Head != "h2" {
				t.Errorf("%s: %+v", id, got)
			}
			if !slices.Equal(got.History, []string{event(1), event(2)}) {
				t.Errorf("%s: the events changed: %s", id, got.History)
			}
			if got.Detail != `{"changes":[{"name":"x"}],"last_verification":{"ok":true}}` || !strings.Contains(got.Body, `"evidence":`+evidence) || strings.Contains(got.Body, "events") {
				t.Errorf("%s: body %s, detail %s", id, got.Body, got.Detail)
			}
			if !json.Valid([]byte(got.Body)) {
				t.Errorf("%s: body %s", id, got.Body)
			}
		}
		if got, err := st.GetShadowSession(ctx, "bad", true); err != nil || got.Body != `{"id":` || !got.Live {
			t.Errorf("unreadable session: %+v %v", got, err)
		}
		if old, err := b.ListKV(ctx, "shadow_sessions"); err != nil || len(old) != 0 {
			t.Errorf("left behind: %v %v", old, err)
		}
		if _, ok, _ := b.GetKV(ctx, "shadow_other", "keep"); !ok {
			t.Error("another namespace was emptied")
		}
	})
}

// The lookups that every request makes use an index and do not read all sessions.
func TestShadowSessionQueriesUseTheirIndexes(t *testing.T) {
	st := sqliteMigrationDB(t).b.(*Store)
	for q, index := range map[string]string{
		`SELECT COUNT(*) FROM shadow_sessions WHERE live = 1 AND tenant_id = 't' AND created_by = 'a'`:                           "idx_shadow_sessions_live",
		`SELECT COUNT(*) FROM shadow_sessions WHERE live = 1`:                                                                    "idx_shadow_sessions_live",
		`SELECT id FROM shadow_sessions WHERE tenant_id = 't' AND created_by = 'a' ORDER BY created_at DESC, id`:                 "idx_shadow_sessions_owner",
		`SELECT id FROM shadow_sessions WHERE tenant_id = 't' ORDER BY created_at DESC, id`:                                      "idx_shadow_sessions_tenant",
		`SELECT promoted_at FROM shadow_sessions WHERE tenant_id = 't' AND app = 'x' AND promoted_at <> '' ORDER BY promoted_at`: "idx_shadow_sessions_promoted",
	} {
		var id, parent, unused int
		var detail string
		if err := st.rdb.QueryRow(`EXPLAIN QUERY PLAN `+q).Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(detail, index) {
			t.Errorf("%s\n  plan %q does not use %s", q, detail, index)
		}
	}
}

// A session whose events are not all there is an error, not a shorter history.
func TestShadowSessionHistoryIsComplete(t *testing.T) {
	eachMigrationDB(t, func(t *testing.T, db migrationDB) {
		ctx, st := context.Background(), db.b.(ShadowSessionStore)
		if err := st.CreateShadowSession(ctx, shadowRow("s", "t", "a"), shadowEvents(1, 3), ShadowLimits{}); err != nil {
			t.Fatal(err)
		}
		if err := db.exec(`DELETE FROM shadow_session_events WHERE seq = 2`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.GetShadowSession(ctx, "s", true); err == nil {
			t.Error("a history with a gap was read")
		}
		if _, err := st.GetShadowSession(ctx, "s", false); err != nil {
			t.Error(err)
		}
	})
}
