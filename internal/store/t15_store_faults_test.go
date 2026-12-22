package store

// T15 — store-level faults at named durable boundaries, on real SQLite.
//
//   - disk full (SQLITE_FULL) at CreateRunIfNotExists, AppendEvent, UpdateKV;
//   - real process death: a child process admitting runs is SIGKILLed at a
//     random moment; every admission it acknowledged must survive restart
//     and the file must pass quick_check.
//
// Invariants: I1 (an admission is all-or-nothing and acknowledged
// admissions are durable), I2 (a failed write never looks like success).
//
// Evidence class: implementation. Disk full is produced with SQLite's
// max_page_count, which takes SQLite's real SQLITE_FULL path but not the
// OS ENOSPC path (a filesystem that fills up mid-fsync is not reproduced).
// The SIGKILL is a real OS signal to a real process; power loss and fsync
// lies are not covered.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
)

func TestT15_DiskFullFailsClosedAndRecovers(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	base := RunRecord{ID: "run-full-0", ActionName: "t15", IdempotencyKey: "k-full-0", State: StatePending, CreatedAt: now, UpdatedAt: now}
	if _, _, err := st.CreateRunIfNotExists(ctx, base); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendEvent(ctx, id, proof.Event{RunID: base.ID, ActionName: base.ActionName, IdempotencyKey: base.IdempotencyKey, EventType: proof.EventAuthorized, TimestampUTC: now, Summary: "created"}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateKV(ctx, "t15", "budget", func([]byte, bool) ([]byte, error) { return []byte("10"), nil }); err != nil {
		t.Fatal(err)
	}
	var pages int
	if err := st.db.QueryRowContext(ctx, `PRAGMA page_count`).Scan(&pages); err != nil {
		t.Fatal(err)
	}
	setMax := func(n int) {
		t.Helper()
		var got int
		if err := st.db.QueryRowContext(ctx, fmt.Sprintf(`PRAGMA max_page_count = %d`, n)).Scan(&got); err != nil {
			t.Fatal(err)
		}
	}
	setMax(pages) // the disk is now full
	big := strings.Repeat("x", 256<<10)

	// Admission under disk full: error, and no partial run.
	full := RunRecord{ID: "run-full-1", ActionName: "t15", IdempotencyKey: "k-full-1", State: StatePending, CreatedAt: now, UpdatedAt: now, Inputs: map[string]string{"blob": big}}
	if _, _, err := st.CreateRunIfNotExists(ctx, full); err == nil {
		t.Fatal("admission succeeded on a full disk")
	}
	if _, err := st.GetRunByIdempotencyKey(ctx, "k-full-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("failed admission left a run behind: %v", err)
	}
	// Event append under disk full: error, chain unchanged.
	before, _ := st.ListEvents(ctx, base.ID)
	if _, err := st.AppendEvent(ctx, id, proof.Event{RunID: base.ID, ActionName: base.ActionName, IdempotencyKey: base.IdempotencyKey, EventType: proof.EventFailed, TimestampUTC: now, Summary: big}); err == nil {
		t.Fatal("event append succeeded on a full disk")
	}
	after, _ := st.ListEvents(ctx, base.ID)
	if len(after) != len(before) {
		t.Fatal("failed append changed the event chain")
	}
	// KV update under disk full: error, old value kept.
	if err := st.UpdateKV(ctx, "t15", "budget", func([]byte, bool) ([]byte, error) { return []byte(big), nil }); err == nil {
		t.Fatal("KV update succeeded on a full disk")
	}
	if v, ok, _ := st.GetKV(ctx, "t15", "budget"); !ok || string(v) != "10" {
		t.Fatalf("failed KV update changed the value: %q", v)
	}
	if rep, err := st.CheckHealth(ctx); err != nil || rep.QuickCheck != "ok" {
		t.Fatalf("database inconsistent after disk-full errors: %+v %v", rep, err)
	}
	// Space returns: the same admission succeeds exactly once.
	setMax(1 << 30)
	if _, created, err := st.CreateRunIfNotExists(ctx, full); err != nil || !created {
		t.Fatalf("admission after recovery: created=%v err=%v", created, err)
	}
	if _, created, err := st.CreateRunIfNotExists(ctx, full); err != nil || created {
		t.Fatalf("retry after recovery created a second run: created=%v err=%v", created, err)
	}
	if _, err := st.AppendEvent(ctx, id, proof.Event{RunID: base.ID, ActionName: base.ActionName, IdempotencyKey: base.IdempotencyKey, EventType: proof.EventFailed, TimestampUTC: now, Summary: "after recovery"}); err != nil {
		t.Fatal(err)
	}
	evs, _ := st.ListEvents(ctx, base.ID)
	if _, err := proof.VerifyBundle(proof.Bundle{SchemaVersion: proof.SchemaVersion, Run: proof.RunSummary{RunID: base.ID, ActionName: base.ActionName, IdempotencyKey: base.IdempotencyKey},
		KeyID: id.KeyID, PublicKeyPEM: id.PublicPEM, RootHash: evs[len(evs)-1].EventHash, Events: evs}); err != nil {
		t.Fatalf("event chain broken across disk-full recovery: %v", err)
	}
}

// TestT15HelperWriter is the child process for the SIGKILL test.
func TestT15HelperWriter(t *testing.T) {
	dir := os.Getenv("SEIGO_T15_WRITER_DIR")
	if dir == "" {
		t.Skip("helper process only")
	}
	st, err := Open(dir)
	if err != nil {
		fmt.Println("ERR", err)
		os.Exit(2)
	}
	for i := 0; ; i++ {
		now := time.Now().UTC().Format(time.RFC3339Nano)
		r := RunRecord{ID: fmt.Sprintf("run-kill-%d", i), ActionName: "t15", IdempotencyKey: fmt.Sprintf("k-kill-%d", i), State: StatePending, CreatedAt: now, UpdatedAt: now,
			Inputs: map[string]string{"pad": strings.Repeat("p", 2048)}}
		if _, _, err := st.CreateRunIfNotExists(context.Background(), r); err != nil {
			fmt.Println("ERR", err)
			os.Exit(3)
		}
		fmt.Printf("ACK %s\n", r.IdempotencyKey) // acknowledged only after commit returned
	}
}

func TestT15_RealSIGKILLLosesNoAcknowledgedAdmission(t *testing.T) {
	if testing.Short() {
		t.Skip("spawns processes")
	}
	rng := rand.New(rand.NewSource(1515))
	for round := 0; round < 3; round++ {
		dir := t.TempDir()
		cmd := exec.Command(os.Args[0], "-test.run=^TestT15HelperWriter$", "-test.v=false")
		cmd.Env = append(os.Environ(), "SEIGO_T15_WRITER_DIR="+dir)
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		acked := map[string]bool{}
		sc := bufio.NewScanner(out)
		target := 20 + rng.Intn(200)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "ACK ") {
				acked[strings.TrimPrefix(line, "ACK ")] = true
				if len(acked) == target {
					_ = cmd.Process.Signal(syscall.SIGKILL)
					break
				}
			} else if strings.HasPrefix(line, "ERR") {
				t.Fatal(line)
			}
		}
		for sc.Scan() { // drain lines already written before the kill
			if line := sc.Text(); strings.HasPrefix(line, "ACK ") {
				acked[strings.TrimPrefix(line, "ACK ")] = true
			}
		}
		_ = cmd.Wait()
		if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); !ok || !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
			t.Fatalf("child was not SIGKILLed: %v", cmd.ProcessState)
		}
		st, err := Open(dir)
		if err != nil {
			t.Fatalf("reopen after SIGKILL: %v", err)
		}
		rep, err := st.CheckHealth(context.Background())
		if err != nil || rep.QuickCheck != "ok" {
			t.Fatalf("quick_check after SIGKILL: %+v %v", rep, err)
		}
		for k := range acked {
			if _, err := st.GetRunByIdempotencyKey(context.Background(), k); err != nil {
				t.Fatalf("acknowledged admission %s lost after SIGKILL: %v", k, err)
			}
		}
		if rep.RunCount < len(acked) || rep.RunCount > len(acked)+1 {
			t.Fatalf("run count %d vs %d acknowledged (at most one unacknowledged commit may survive)", rep.RunCount, len(acked))
		}
		t.Logf("round %d: killed after %d acks; %d runs on disk", round, len(acked), rep.RunCount)
		_ = st.Close()
	}
}
