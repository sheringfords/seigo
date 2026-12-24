package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sheringfords/seigo/internal/config"
)

// cmdExampleTarget serves the stand-in that a new seigo.yaml points to, so
// that a first call has somewhere harmless to go.
func cmdExampleTarget(args []string) int {
	fs := flag.NewFlagSet("example-target", flag.ContinueOnError)
	listen := fs.String("listen", config.StarterTargetAddr, "loopback address to listen on")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil || !config.LoopbackHost(host) || fs.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "usage: seigo example-target [--listen <loopback IP address>:<port>]")
		return 2
	}
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv := &http.Server{Handler: &standIn{log: os.Stderr}, ReadHeaderTimeout: 10 * time.Second}
	go func() { <-ctx.Done(); _ = srv.Close() }()
	fmt.Fprintf(os.Stderr, "Example target on http://%s: it moves nothing, and prints every call that Seigo lets through.\n", l.Addr())
	if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	return 0
}
