package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/tx"
)

// txEngine is the engine that runs a saga's inverse actions from seigo.yaml in
// the working directory. Settling runs needs no configuration, so resolve
// works without the file.
func txEngine(be store.Backend, id *proof.Identity, needConfig bool) (*engine.Engine, error) {
	wd := workDir()
	cfg, err := config.Load(filepath.Join(wd, config.DefaultConfigFile))
	if err != nil {
		if needConfig || !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		cfg = &config.Config{}
	}
	return engine.New(cfg, be, id, wd), nil
}

func txFail(err error) int {
	fmt.Fprintf(os.Stderr, "error: %v\n", err)
	return 1
}

func txPrint(v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(b))
}

// txRepair exits 0 only when the repair is complete.
func txRepair(coord *tx.Coordinator, be store.Backend, id *proof.Identity, txID, step, reason, actor string, allowUnverified, acceptOrphans, planOnly bool) int {
	if txID == "" || step == "" || (!planOnly && strings.TrimSpace(reason) == "") {
		fmt.Fprintln(os.Stderr, "usage: seigo tx repair <tx-id> --step <failed-step> --reason \"...\" [--allow-unverified] [--accept-orphans] [--actor <label>]\n       seigo tx repair <tx-id> --step <failed-step> --plan")
		return 2
	}
	if planOnly {
		s, err := coord.Get(context.Background(), txID)
		if err != nil {
			return txFail(err)
		}
		plan, err := coord.PlanFor(context.Background(), s, step)
		if err != nil {
			return txFail(err)
		}
		txPrint(plan)
		return 0
	}
	eng, err := txEngine(be, id, true)
	if err != nil {
		return txFail(err)
	}
	rep, err := coord.RepairStep(context.Background(), txID, step, reason, tx.RepairOptions{
		Compensate: tx.EngineCompensatorWithOptions(eng, txID, allowUnverified), IdempotentCompensate: true, AcceptOrphans: acceptOrphans, Actor: actor,
	})
	if err != nil {
		return txFail(err)
	}
	txPrint(rep)
	if rep.Complete {
		return 0
	}
	for _, st := range rep.Uncertain {
		fmt.Fprintf(os.Stderr, "held: the inverse of step %s may or may not have been applied. Check the target, then:\n  seigo tx resolve %s --step %s --outcome <applied|not_applied> --reason \"...\"\n", st, txID, st)
	}
	fmt.Fprintf(os.Stderr, "the repair of %s is not complete; run it again to continue its plan\n", step)
	return 1
}

func txResolve(coord *tx.Coordinator, be store.Backend, id *proof.Identity, txID, step, outcome, reason, actor, attempt string) int {
	if txID == "" || step == "" || outcome == "" || strings.TrimSpace(reason) == "" {
		fmt.Fprintln(os.Stderr, "usage: seigo tx resolve <tx-id> --step <held-step> --outcome <applied|not_applied> --reason \"...\" [--attempt <comp-attempt-id>] [--actor <label>]")
		return 2
	}
	eng, err := txEngine(be, id, false)
	if err != nil {
		return txFail(err)
	}
	rep, err := coord.ResolveStep(context.Background(), txID, step, tx.ResolveRequest{
		Outcome: outcome, Reason: reason, Actor: actor, AttemptID: attempt, Settle: tx.EngineSettler(eng, txID),
	})
	if err != nil {
		return txFail(err)
	}
	txPrint(rep)
	if rep.RepairStep != "" {
		fmt.Fprintf(os.Stderr, "continue the repair with: seigo tx repair %s --step %s --reason \"...\"\n", txID, rep.RepairStep)
	}
	return 0
}
