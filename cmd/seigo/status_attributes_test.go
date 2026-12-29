package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/model"
	"github.com/sheringfords/seigo/internal/store"
)

func TestStatusShowsSearchAttributes(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "seigo.yaml"), []byte("version: 1\nactions: {ship: {command: \"true\"}}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SEIGO_WORKDIR", dir)
	eng, done, err := openEngineWithOptions(true, "", "")
	if err != nil {
		t.Fatal(err)
	}
	const at = "2026-01-01T00:00:00.000000Z"
	err = eng.Store.CreateRun(t.Context(), store.RunRecord{ID: "run_1", ActionName: "ship", IdempotencyKey: "k", State: store.StateVerified, CreatedAt: at, UpdatedAt: at, SearchAttributes: model.Attributes{
		"customer": {Type: model.AttributeString, Text: "https://x.example/?token=hunter2"}, "amount": {Type: model.AttributeInt, Int: -5}, "due": {Type: model.AttributeTimestamp, Int: 1_000_000}}})
	done()
	if err != nil {
		t.Fatal(err)
	}
	code, out, errOut := captured(t, func() int { return cmdStatus([]string{"run_1"}) })
	if code != 0 || strings.Contains(out, "hunter2") {
		t.Fatalf("%d %s %s", code, out, errOut)
	}
	amount, customer, due := strings.Index(out, "amount=-5\n"), strings.Index(out, "customer=https://x.example/"), strings.Index(out, "due=1970-01-01T00:00:01Z\n")
	if amount < 0 || customer < amount || due < customer {
		t.Fatalf("got %s", out)
	}
}
