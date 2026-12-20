package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/sheringfords/seigo/internal/sim"
)

func main() {
	seed := flag.Int64("seed", sim.DefaultSeed, "deterministic PRNG seed")
	schedules := flag.Int("schedules", 5000, "number of deterministic fault-injection schedules to run")
	dstMode := flag.Bool("dst", false, "run RFC-005 deterministic real-kernel simulation (sim.RunDST)")
	steps := flag.Int("steps", 200, "number of deterministic kernel steps when --dst is set")
	flag.Parse()

	if *dstMode {
		rep, err := sim.RunDST(context.Background(), sim.DSTOptions{
			Seed:  uint64(*seed),
			Steps: *steps,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "dst simulation error: %v\n", err)
			os.Exit(1)
		}
		fmt.Print(rep.FormatTable())
		if !rep.OK() {
			os.Exit(1)
		}
		return
	}

	rep, err := sim.Run(context.Background(), sim.Options{
		Seed:      *seed,
		Schedules: *schedules,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "simulation error: %v\n", err)
		os.Exit(1)
	}
	fmt.Print(rep.FormatTable())
	if !rep.OK() {
		os.Exit(1)
	}
}
