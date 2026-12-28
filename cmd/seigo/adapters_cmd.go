package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sheringfords/seigo/internal/adapters/codemode"
	"github.com/sheringfords/seigo/internal/adapters/effect"
	"github.com/sheringfords/seigo/internal/adapters/inference"
	"github.com/sheringfords/seigo/internal/config"
)

const codemodeUsage = `usage:
  seigo codemode serve [--server <url>] [--listen 127.0.0.1:7790] [--tls-cert <pem> --tls-key <pem>]

Gates each tool call of a program that a model wrote. The gateway sends them to
the Seigo server as SEIGO_TOKEN. The harness registers executions with
SEIGO_CODEMODE_CONTROL_TOKEN (at least 32 characters). Keep both from the sandbox.`

const inferenceUsage = `usage:
  seigo inference serve [--listen 127.0.0.1:7795] [--tls-cert <pem> --tls-key <pem>]
                        [--engine vllm|sglang|sglang-low-first --upstream <url>]
                        [--observational <target>:<tool or /path> ... --read-budget <n> [--server <url>]]

Each half is off unless its flags are given. With --upstream, it turns Seigo's
wait class into the engine's request priority. A class that goes ahead of other
requests counts only from a harness that shows SEIGO_PRIORITY_TOKEN (at least 32
characters) in X-Seigo-Priority-Token; without that variable none does. With --observational, it runs
drafts of those reads through the Seigo server as SEIGO_TOKEN; the harness shows
SEIGO_INFERENCE_TOKEN (at least 32 characters).`

func cmdCodemode(args []string) int { return runCodemodeCmd(args, os.Stderr) }

func runCodemodeCmd(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("codemode", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server := fs.String("server", defaultServer(), "Seigo server URL (or set SEIGO_SERVER)")
	l := listenFlags(fs, "127.0.0.1:7790")
	if len(args) == 0 || args[0] != "serve" || fs.Parse(args[1:]) != nil || fs.NArg() > 0 {
		fmt.Fprintln(stderr, codemodeUsage)
		return 2
	}
	client, err := effect.NewClient(*server, os.Getenv("SEIGO_TOKEN"), 0)
	if err == nil {
		var g *codemode.Gateway
		if g, err = codemode.New(client, os.Getenv("SEIGO_CODEMODE_CONTROL_TOKEN"), nil); err == nil {
			return l.serve("code-mode gateway", g.Handler(), stderr)
		}
	}
	fmt.Fprintf(stderr, "error: %v\n", err)
	return 2
}

func cmdInference(args []string) int { return runInferenceCmd(args, os.Stderr) }

func runInferenceCmd(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("inference", flag.ContinueOnError)
	fs.SetOutput(stderr)
	engine := fs.String("engine", "", "vllm, sglang, or sglang-low-first (SGLang with --schedule-low-priority-values-first)")
	upstream := fs.String("upstream", "", "the engine's address")
	server := fs.String("server", defaultServer(), "Seigo server URL for drafts (or set SEIGO_SERVER)")
	budget := fs.Int("read-budget", 0, "drafts per session")
	var reads listFlag
	fs.Var(&reads, "observational", "a reviewed read without side effects, target:tool or target:/path, repeatable")
	l := listenFlags(fs, "127.0.0.1:7795")
	if len(args) == 0 || args[0] != "serve" || fs.Parse(args[1:]) != nil || fs.NArg() > 0 {
		fmt.Fprintln(stderr, inferenceUsage)
		return 2
	}
	o := inference.Options{Engine: inference.Engine(*engine), Upstream: *upstream, PriorityToken: os.Getenv("SEIGO_PRIORITY_TOKEN"), ReadBudget: *budget, Token: os.Getenv("SEIGO_INFERENCE_TOKEN")}
	var err error
	for _, r := range reads {
		ob, perr := inference.ParseObservation(r)
		err = errors.Join(err, perr)
		o.Observational = append(o.Observational, ob)
	}
	if len(reads) > 0 || *budget != 0 {
		var cerr error
		o.Seigo, cerr = effect.NewClient(*server, os.Getenv("SEIGO_TOKEN"), 0)
		err = errors.Join(err, cerr)
	}
	if err == nil {
		var a *inference.Adapter
		if a, err = inference.New(o); err == nil {
			return l.serve("inference adapter", a, stderr)
		}
	}
	fmt.Fprintf(stderr, "error: %v\n", err)
	return 2
}

type listener struct{ addr, cert, key *string }

func listenFlags(fs *flag.FlagSet, addr string) listener {
	return listener{fs.String("listen", addr, "listen address"),
		fs.String("tls-cert", "", "certificate PEM, required unless --listen is a loopback IP address"),
		fs.String("tls-key", "", "private key PEM of the certificate")}
}

// serve runs h until the process is told to stop. Tokens never cross a network
// in clear.
func (l listener) serve(name string, h http.Handler, stderr io.Writer) int {
	host, _, err := net.SplitHostPort(*l.addr)
	if err == nil && (*l.cert == "") != (*l.key == "") {
		err = errors.New("--tls-cert and --tls-key go together")
	}
	if err == nil && *l.cert == "" && !config.LoopbackHost(host) {
		err = errors.New("listening on another address than a loopback IP address needs --tls-cert and --tls-key")
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	ln, err := net.Listen("tcp", *l.addr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 64 << 10}
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
		_ = srv.Close() // whoever is still there
	}()
	fmt.Fprintf(stderr, "Seigo %s listening on %s\n", name, ln.Addr())
	if *l.cert != "" {
		err = srv.ServeTLS(ln, *l.cert, *l.key)
	} else {
		err = srv.Serve(ln)
	}
	if !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	<-done
	return 0
}
