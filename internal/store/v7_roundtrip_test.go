package store

// Stage 4 schema contract on both backends: migration v7 (memory_entries.
// meta_json) round-trips, and run reads return tenant_id and principal_id
// (they were silently dropped before Stage 4). Invariants: I1 (operation
// identity is tenant-scoped, so a read must not lose the tenant), I8 (memory
// metadata that gates retrieval must survive storage).

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"
)

type v7Backend interface {
	RelationalStore
	CreateRun(ctx context.Context, r RunRecord) error
	GetRunByID(ctx context.Context, id string) (*RunRecord, error)
	GetRunByIdempotencyKey(ctx context.Context, key string) (*RunRecord, error)
	ListRuns(ctx context.Context, limit int) ([]RunRecord, error)
}

func runV7RoundTrip(t *testing.T, be v7Backend) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	meta := `{"tenant":"acme","readers":["agent-1"],"class":"observation","origin":"web:example"}`
	if _, err := be.InsertMemoryEntry(ctx, MemoryEntryRow{
		ID: "v7-mem-" + suffix, Principal: "v7-p-" + suffix, SessionID: "s", BranchID: "main", Epoch: 1,
		EntryKind: "fact", Provenance: "trusted_user", Content: "c", TaintLabelsJSON: `[]`, CreatedAt: now,
		Partition: "trusted:[]", MetaJSON: meta,
	}, 16, 16, 4); err != nil {
		t.Fatal(err)
	}
	rows, err := be.QueryMemoryEntries(ctx, "v7-p-"+suffix, true)
	if err != nil || len(rows) != 1 || rows[0].MetaJSON != meta {
		t.Fatalf("meta_json round trip: rows=%+v err=%v", rows, err)
	}
	run := RunRecord{ID: "v7-run-" + suffix, ActionName: "v7", IdempotencyKey: "v7-key-" + suffix, State: "PENDING",
		CreatedAt: now, UpdatedAt: now, TenantID: "acme", PrincipalID: "agent-1"}
	if err := be.CreateRun(ctx, run); err != nil {
		t.Fatal(err)
	}
	got, err := be.GetRunByID(ctx, run.ID)
	if err != nil || got == nil || got.TenantID != "acme" || got.PrincipalID != "agent-1" {
		t.Fatalf("GetRunByID lost tenant/principal: %+v %v", got, err)
	}
	got, err = be.GetRunByIdempotencyKey(ctx, run.IdempotencyKey)
	if err != nil || got == nil || got.TenantID != "acme" || got.PrincipalID != "agent-1" {
		t.Fatalf("GetRunByIdempotencyKey lost tenant/principal: %+v %v", got, err)
	}
	list, err := be.ListRuns(ctx, 500)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range list {
		if r.ID == run.ID && (r.TenantID != "acme" || r.PrincipalID != "agent-1") {
			t.Fatalf("ListRuns lost tenant/principal: %+v", r)
		}
	}
}

func TestV7RoundTripSQLite(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	runV7RoundTrip(t, st)
}

func TestV7RoundTripPostgres(t *testing.T) {
	dsn := os.Getenv("SEIGO_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("SEIGO_TEST_PG_DSN not set")
	}
	pg, err := OpenPostgres(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pg.Close() }()
	runV7RoundTrip(t, pg)
}
