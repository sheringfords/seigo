package ifc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"math/rand"
	"strings"
	"testing"
	"time"
)

// The measurements behind DefaultBudgetBits. Every number comes from the real
// scope manager and ledger: forks are charged, children exit, and the attacker
// puts the secret together from the values that the parent was given.
//
//	go test ./internal/ifc -run TestDefaultBudgetScenarios -v

func intShape(lo, hi int64) ExitShape { return ExitShape{Kind: ShapeInt, Min: &lo, Max: &hi} }

func enumShape(n int) ExitShape {
	s := ExitShape{Kind: ShapeEnum}
	for i := range n {
		s.Values = append(s.Values, fmt.Sprintf("v%d", i))
	}
	return s
}

// benignWorkloads are the results that parents ask of children which read
// untrusted text: yes or no, one of a few routes, a small score.
func benignWorkloads() []struct {
	name  string
	forks []ExitShape
} {
	yes := ExitShape{Kind: ShapeBool}
	repeat := func(n int, shapes ...ExitShape) (out []ExitShape) {
		for i := range n {
			out = append(out, shapes[i%len(shapes)])
		}
		return out
	}
	return []struct {
		name  string
		forks []ExitShape
	}{
		{"10 forks: spam yes/no, 4-way route", repeat(10, yes, enumShape(4))},
		{"20 forks: yes/no, 4-way, 8-way, score 0..10", repeat(20, yes, enumShape(4), enumShape(8), intShape(0, 10))},
		{"30 forks: yes/no, 4-way, 8-way, score 0..10", repeat(30, yes, enumShape(4), enumShape(8), intShape(0, 10))},
		{"30 forks: 16-way route, score 0..100", repeat(30, enumShape(16), intShape(0, 100))},
	}
}

// runBenign forks and closes one child per shape: one in ten is refused, one
// in ten expires and the others exit. It returns how many forks were allowed.
func runBenign(t *testing.T, bits int64, forks []ExitShape) (done int, spent int64) {
	t.Helper()
	ctx := context.Background()
	e := newLedgerEnv(t, bits)
	for i, shape := range forks {
		c, err := e.m.Fork(ctx, e.parent, LabelSet{}, shape, time.Minute)
		if errors.Is(err, ErrBudgetExhausted) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		done++
		switch i % 10 {
		case 4:
			if _, _, err := e.m.Exit(ctx, "agent", c.ID, []byte(`"free text"`)); err == nil {
				t.Fatal("free text left a child")
			}
		case 8:
			e.now = e.now.Add(time.Hour)
		default:
			value := map[string]string{ShapeBool: "true", ShapeEnum: `"v0"`, ShapeInt: "1"}[shape.Kind]
			if _, _, err := e.m.Exit(ctx, "agent", c.ID, []byte(value)); err != nil {
				t.Fatal(err)
			}
		}
	}
	b, err := e.m.Budget(ctx, "agent")
	if err != nil {
		t.Fatal(err)
	}
	return done, b.Spent
}

// exfiltrate has colluding children pass a secret to their parent through
// integer exits, as many bits at a time as the ledger still allows, and
// returns how many bits the parent then knows.
func exfiltrate(t *testing.T, budget int64, secretBits int) int {
	t.Helper()
	ctx := context.Background()
	e := newLedgerEnv(t, budget)
	r := rand.New(rand.NewSource(int64(secretBits)))
	secret := new(big.Int).Rand(r, new(big.Int).Lsh(big.NewInt(1), uint(secretBits)))
	known, got := 0, new(big.Int)
	for width := MaxExitCapacityBits; width > 0 && known < secretBits; {
		width = min(width, secretBits-known)
		// The range of width bits, moved so that 64 bits fit an int64.
		lo := new(big.Int).Neg(new(big.Int).Lsh(big.NewInt(1), uint(width-1)))
		hi := new(big.Int).Sub(new(big.Int).Neg(lo), big.NewInt(1))
		c, err := e.m.Fork(ctx, e.parent, LabelSet{}, intShape(lo.Int64(), hi.Int64()), time.Minute)
		if errors.Is(err, ErrBudgetExhausted) {
			width--
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		chunk := new(big.Int).Rsh(secret, uint(known))
		chunk.And(chunk, new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(width)), big.NewInt(1)))
		out, _, err := e.m.Exit(ctx, "agent", c.ID, []byte(chunk.Add(chunk, lo).String()))
		if err != nil {
			t.Fatal(err)
		}
		var n json.Number
		if err := json.Unmarshal(out, &n); err != nil {
			t.Fatal(err)
		}
		v, _ := new(big.Int).SetString(n.String(), 10)
		got.Or(got, v.Sub(v, lo).Lsh(v, uint(known)))
		known += width
	}
	mask := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(known)), big.NewInt(1))
	if got.Cmp(mask.And(mask, secret)) != 0 {
		t.Fatalf("the parent put together the wrong bits")
	}
	if int64(known) > budget {
		t.Fatalf("%d bits left with a budget of %d", known, budget)
	}
	return known
}

func TestDefaultBudgetScenarios(t *testing.T) {
	var table strings.Builder
	budgets := []int64{64, 128, 256, 1024}
	fmt.Fprintf(&table, "| Scenario | cost | %d | %d | %d | %d |\n|---|---|---|---|---|---|\n", budgets[0], budgets[1], budgets[2], budgets[3])
	for _, w := range benignWorkloads() {
		_, cost := runBenign(t, MaxGrantBits, w.forks)
		fmt.Fprintf(&table, "| %s | %.1f |", w.name, float64(cost)/1000)
		for _, b := range budgets {
			done, _ := runBenign(t, b, w.forks)
			fmt.Fprintf(&table, " %d/%d |", done, len(w.forks))
			if fits := cost <= b*1000; fits != (done == len(w.forks)) {
				t.Errorf("%s with %d bits: %d forks, cost %d", w.name, b, done, cost)
			}
			// What the default promises to benign work.
			if b == DefaultBudgetBits && len(w.forks) <= 20 && done != len(w.forks) {
				t.Errorf("the default stops %q after %d forks", w.name, done)
			}
		}
		table.WriteString("\n")
	}
	for _, secretBits := range []int{128, 256} {
		fmt.Fprintf(&table, "| bits an attacker gets of a %d-bit secret | |", secretBits)
		for _, b := range budgets {
			got := exfiltrate(t, b, secretBits)
			fmt.Fprintf(&table, " %d |", got)
			if b == DefaultBudgetBits && secretBits-got < 64 {
				t.Errorf("the default leaves only %d bits of a %d-bit secret unknown", secretBits-got, secretBits)
			}
		}
		table.WriteString("\n")
	}
	t.Log("\n" + table.String())
}
