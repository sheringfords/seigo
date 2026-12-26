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
	"strings"
	"syscall"
	"time"

	"github.com/sheringfords/seigo/internal/studio"
)

// cmdStudio serves the local page for an operator's decisions.
func cmdStudio(args []string) int {
	fs := flag.NewFlagSet("studio", flag.ContinueOnError)
	server := fs.String("server", defaultServer(), "Seigo server URL (or set SEIGO_SERVER)")
	listen := fs.String("listen", "127.0.0.1:7702", "loopback IP address and port of the page")
	tokenEnv := fs.String("token-env", "SEIGO_TOKEN", "environment variable that holds the operator's token")
	envFile := fs.String("env-file", "", "read that variable from this file (mode 0600), e.g. ~/.config/seigo/env")
	readOnly := fs.Bool("read-only", false, "show changes, and refuse every decision")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: seigo studio [--server <url>] [--listen 127.0.0.1:7702] [--token-env SEIGO_TOKEN] [--env-file <file>] [--read-only]")
		return 2
	}
	if *envFile != "" {
		if err := loadEnv(*envFile, true); err != nil {
			return fail(err)
		}
	}
	token := strings.TrimSpace(os.Getenv(*tokenEnv))
	if token == "" {
		fmt.Fprintf(os.Stderr, "error: %s is not set: Studio needs an operator's token (another variable: --token-env)\n", *tokenEnv)
		return 2
	}
	if host, _, err := net.SplitHostPort(*listen); err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		fmt.Fprintln(os.Stderr, "error: --listen must be a loopback IP address and a port: whoever reaches Studio can try to act as its operator")
		return 2
	}
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		return fail(err)
	}
	s, err := studio.New(studio.Options{Upstream: *server, Token: token, Host: l.Addr().String(), ReadOnly: *readOnly})
	if err != nil {
		_ = l.Close()
		return fail(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv := &http.Server{Handler: s, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
		_ = srv.Close()
	}()
	fmt.Fprintf(os.Stderr, "Seigo Studio: http://%s\nAccess code:  %s\nWhoever has the code decides as this token's operator. Ctrl-C ends it.\n", l.Addr(), s.Code())
	err = srv.Serve(l)
	stop()
	<-stopped
	if !errors.Is(err, http.ErrServerClosed) {
		return fail(err)
	}
	return 0
}
