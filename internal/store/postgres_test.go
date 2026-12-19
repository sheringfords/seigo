package store_test

import (
	"context"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/store"
)

func TestPostgresSchemaAndSQLiteCounters(t *testing.T) {
	ddl := store.PostgresSchemaSQL()
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS runs",
		"idempotency_key TEXT NOT NULL UNIQUE",
		"retry_count INTEGER NOT NULL DEFAULT 0",
		"CREATE TABLE IF NOT EXISTS events",
		"BIGSERIAL PRIMARY KEY",
		"UNIQUE(run_id, seq)",
	} {
		if !strings.Contains(ddl, want) {
			t.Fatalf("PostgresSchemaSQL missing %q", want)
		}
	}

	// OpenBackend with empty DSN selects SQLite and implements store.Backend counters.
	dir := t.TempDir()
	ctx := context.Background()
	be, kind, err := store.OpenBackend(ctx, dir, "")
	if err != nil {
		t.Fatalf("OpenBackend sqlite: %v", err)
	}
	defer func() { _ = be.Close() }()
	if kind != "sqlite" {
		t.Fatalf("expected kind=sqlite, got %q", kind)
	}

	if err := be.CreateRun(ctx, store.RunRecord{
		ID:             "run_pgt_1",
		ActionName:     "refund.create",
		IdempotencyKey: "k-1",
		Inputs:         map[string]string{"amount": "500"},
		InputHash:      "h1",
		State:          "UNCERTAIN",
		CreatedAt:      "2026-12-20T00:00:00.000000Z",
		UpdatedAt:      "2026-12-20T00:00:00.000000Z",
	}); err != nil {
		t.Fatalf("CreateRun: %v", err)
	}

	unc, err := be.CountOpenUncertain(ctx, "refund.create")
	if err != nil || unc != 1 {
		t.Fatalf("expected 1 open uncertain, got %d err=%v", unc, err)
	}
	allUnc, err := be.CountOpenUncertain(ctx, "")
	if err != nil || allUnc != 1 {
		t.Fatalf("expected 1 total open uncertain, got %d err=%v", allUnc, err)
	}
	since, err := be.CountRunsSince(ctx, "refund.create", "2026-12-19T00:00:00.000000Z")
	if err != nil || since != 1 {
		t.Fatalf("expected 1 run since timestamp, got %d err=%v", since, err)
	}
}
