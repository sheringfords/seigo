package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/lease"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/shadow"
	"github.com/sheringfords/seigo/internal/statedir"
	"github.com/sheringfords/seigo/internal/store"
)

const verifierUsage = `usage:
On the worker, which holds no key or credential of the Seigo server:
  seigo verifier keygen --key-file <file>
  seigo verifier serve --worker-id <id> --incarnation <n> --key-file <file> --authority-key <signing.pub>
                       (--sandbox-profile docker|podman --sandbox-image <image> |
                        --sandbox-profile unshare [--sandbox-network none|loopback] [--sandbox-read <dir>]... [--allow-no-limits] |
                        --sandbox-profile seatbelt [--sandbox-read <dir>]... --allow-no-limits |
                        --sandbox "<command prefix>" [--sandbox-group <gid>] | --allow-unsandboxed)
                       [--chain-file <file>] [--listen 127.0.0.1:7800] [--tls-cert <pem> --tls-key <pem>] [--work-dir <dir>]
                       [--postgres-dsn-env <name>] [--pg-bin-dir <dir>] [--max-file-mb 4096]
  seigo verifier check-sandbox [--sandbox-profile <profile>] [--sandbox-image <image>] [--sandbox-network none|loopback] [--sandbox-read <dir>]...
                       (try the profiles on this machine; exit 1 if none of them, or not the named one, works)

On the Seigo server's host:
  seigo verifier enroll --worker-id <id> --public-key <base64> [--replaces <current incarnation>] [--state <dir>] [--dsn <dsn>]
  seigo verifier revoke --worker-id <id> [--state <dir>] [--dsn <dsn>]`

func cmdVerifier(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, verifierUsage)
		return 2
	}
	fs := flag.NewFlagSet("verifier "+args[0], flag.ContinueOnError)
	id := fs.String("worker-id", "", "the worker's ID, as in verifier_worker_id")
	keyFile := fs.String("key-file", "", "the worker's own Ed25519 key")
	incarnation := fs.Uint64("incarnation", 0, "the incarnation that enroll printed")
	authority := fs.String("authority-key", "", "the Seigo server's signing.pub: the worker takes orders from nobody else")
	listen := fs.String("listen", "127.0.0.1:7800", "listen address")
	tlsCert := fs.String("tls-cert", "", "certificate PEM, required unless --listen is a loopback address")
	tlsKey := fs.String("tls-key", "", "private key PEM of the certificate")
	workDir := fs.String("work-dir", "", "where to create this worker's private directory (default: the system's temporary directory)")
	sandbox := fs.String("sandbox", "", "words put before every candidate command, best one that starts a fresh container per command")
	profile := fs.String("sandbox-profile", "", "docker or podman: a new locked-down container without network per candidate command; unshare: new Linux namespaces without network and with a root directory of their own; seatbelt: a process that macOS confines")
	chainFile := fs.String("chain-file", "", "where this worker keeps the chain of its attestations, by which Seigo recognizes a copy of it (default: the key file's name with .chain)")
	image := fs.String("sandbox-image", "", "local image with the tools of the candidates, for docker and podman; it is never pulled")
	network := fs.String("sandbox-network", shadow.NetworkNone, "for unshare, none: no network at all; loopback: programs of one command can reach each other on 127.0.0.1, and nothing else")
	noLimits := fs.Bool("allow-no-limits", false, "let --sandbox-profile unshare or seatbelt run where nothing limits the processors, memory and processes of a candidate")
	filesExposed := fs.Bool("allow-files-exposed", false, "for --sandbox-profile unshare; without effect: that profile now always hides this machine's files")
	socketsExposed := fs.Bool("allow-sockets-exposed", false, "let --sandbox-profile unshare run on a kernel below Landlock ABI 9, where candidates can connect to the Unix sockets that this user can open")
	var readable inputList
	fs.Var(&readable, "sandbox-read", "for unshare and seatbelt: a directory with tools that candidates need, besides /usr and the like (repeatable)")
	group := fs.Int("sandbox-group", 0, "numeric group of the sandbox's user: it gets access to the files of a job. Leave it out if the sandbox runs as this user")
	unsandboxed := fs.Bool("allow-unsandboxed", false, "run candidates as this worker's own user, who can read the worker's key")
	dsnEnv := fs.String("postgres-dsn-env", "", "variable that holds the DSN of this worker's own throwaway PostgreSQL")
	pgBin := fs.String("pg-bin-dir", "", "directory of pg_restore")
	maxMB := fs.Int64("max-file-mb", 4096, "largest tree or database copy to accept")
	pub := fs.String("public-key", "", "the key that keygen printed")
	replaces := fs.Uint64("replaces", 0, "the incarnation that this enrollment replaces (0: none)")
	stateFlag := fs.String("state", "", "shared state directory")
	dsn := fs.String("dsn", "", "PostgreSQL DSN (or set SEIGO_DSN)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	fail := func(code int, err error) int {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return code
	}
	// No program that this one starts gets a file that this one was started with.
	if err := shadow.KeepFilesHere(); err != nil {
		return fail(1, err)
	}
	switch {
	case args[0] == "sandbox-start": // the unshare profile starts it for each command
		code, err := shadow.StartSandbox(args[1:], "verifier", "sandbox-init")
		if err != nil {
			return fail(125, fmt.Errorf("sandbox: %w", err))
		}
		return code
	case args[0] == "sandbox-init": // sandbox-start starts it, in new namespaces
		if err := shadow.InitSandbox(args[1:]); err != nil {
			return fail(125, fmt.Errorf("sandbox: %w", err))
		}
		return 0 // not reached: the process became the command
	case args[0] == "sandbox-link": // a sandbox profile starts it, beside the command
		code, err := shadow.LinkSandbox(args[1:])
		if err != nil {
			return fail(125, fmt.Errorf("sandbox: %w", err))
		}
		return code
	case fs.NArg() > 0:
	case args[0] == "check-sandbox":
		return checkSandbox(*profile, *image, *network, readable, os.Stdout)
	case args[0] == "keygen" && *keyFile != "":
		key, err := newWorkerKey(*keyFile)
		if err != nil {
			return fail(1, err)
		}
		fmt.Println(base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)))
		return 0
	case (args[0] == "enroll" && *pub != "" || args[0] == "revoke") && *id != "":
		return enrollWorker(args[0], *id, *pub, *replaces, *stateFlag, *dsn)
	case args[0] == "serve" && *id != "" && *keyFile != "" && *authority != "" && *incarnation > 0:
		ways := 0
		for _, chosen := range []bool{*sandbox != "", *profile != "", *unsandboxed} {
			if chosen {
				ways++
			}
		}
		if ways != 1 {
			return fail(2, errors.New("say how candidates run, in one way: --sandbox-profile, --sandbox \"<command prefix>\", or --allow-unsandboxed"))
		}
		var box *shadow.SandboxProfile
		if *profile != "" {
			var err error
			if box, err = sandboxProfile(*profile, *image, *network, readable); err != nil {
				return fail(2, err)
			}
			if *profile != shadow.SandboxUnshare && (*filesExposed || *socketsExposed) {
				return fail(2, errors.New("--allow-files-exposed and --allow-sockets-exposed belong to --sandbox-profile unshare"))
			}
			if err := useLimits(box, *profile, *noLimits); err != nil {
				return fail(2, err)
			}
			if err := box.Linked(); err != nil && *dsnEnv != "" {
				return fail(2, fmt.Errorf("--postgres-dsn-env: candidates in this sandbox profile could not reach a PostgreSQL copy: %w", err))
			}
		} else if *image != "" {
			return fail(2, errors.New("--sandbox-image belongs to --sandbox-profile docker or podman"))
		} else if *network != shadow.NetworkNone {
			return fail(2, errors.New("--sandbox-network belongs to --sandbox-profile unshare"))
		} else if len(readable) > 0 || *filesExposed || *socketsExposed || *noLimits {
			return fail(2, errors.New("--sandbox-read, --allow-no-limits, --allow-files-exposed and --allow-sockets-exposed belong to a --sandbox-profile"))
		}
		if *group < 0 || *group > 0 && *sandbox == "" {
			return fail(2, errors.New("--sandbox-group is the numeric group of a --sandbox that runs as another user"))
		}
		if (*tlsCert == "") != (*tlsKey == "") {
			return fail(2, errors.New("--tls-cert and --tls-key belong together"))
		}
		host, _, err := net.SplitHostPort(*listen)
		if err != nil || *tlsCert == "" && !config.LoopbackHost(host) {
			return fail(2, errors.New("--listen needs a loopback IP address, or --tls-cert and --tls-key: orders carry a copy of the database"))
		}
		if err := checkWorkerHost(*stateFlag); err != nil {
			return fail(2, err)
		}
		key, err := readWorkerKey(*keyFile)
		if err != nil {
			return fail(1, err)
		}
		pem, err := os.ReadFile(*authority)
		if err != nil {
			return fail(1, err)
		}
		trusted, err := proof.ParsePublicKeyPEM(string(pem))
		if err != nil {
			return fail(1, errors.New("--authority-key is not an Ed25519 public key"))
		}
		w := &shadow.Worker{ID: *id, Incarnation: *incarnation, Key: key, Authority: trusted,
			Sandbox: strings.Fields(*sandbox), Profile: box, Group: *group, Log: os.Stderr, MaxFile: *maxMB << 20}
		if *chainFile == "" {
			*chainFile = *keyFile + ".chain"
		}
		if err := w.OpenChain(*chainFile); err != nil {
			return fail(1, fmt.Errorf("the chain of attestations: %w (see --chain-file)", err))
		}
		if *dsnEnv != "" {
			w.Postgres = &config.ShadowDatabase{Driver: "postgres", DSNEnv: *dsnEnv, PGBinDir: *pgBin}
		}
		if *unsandboxed {
			fmt.Fprint(os.Stderr, unsandboxedWarning)
		}
		remove, err := w.Prepare(*workDir)
		if err != nil {
			return fail(1, err)
		}
		if box != nil {
			for _, file := range []string{*keyFile, *chainFile, *tlsKey} {
				if file == "" {
					continue
				}
				if file, err = filepath.Abs(file); err != nil {
					return fail(1, errors.Join(err, remove()))
				}
				box.Secrets = append(box.Secrets, file)
			}
			if err := box.Check(context.Background(), w.Dir); err != nil {
				return fail(1, errors.Join(err, remove()))
			}
			if err := box.Linked(); err != nil {
				if *dsnEnv != "" {
					return fail(1, errors.Join(fmt.Errorf("--postgres-dsn-env: candidates could not reach a PostgreSQL copy: %w", err), remove()))
				}
				fmt.Fprintf(os.Stderr, "Seigo verifier: this sandbox profile cannot run a replay, and refuses orders for one: %v\n", err)
			}
			fmt.Fprintf(os.Stderr, "Seigo verifier: sandbox profile %s: %s\n", *profile, box.Isolation())
		}
		code := serveWorker(w, *listen, *tlsCert, *tlsKey)
		if err := remove(); err != nil {
			return fail(1, err)
		}
		return code
	}
	fmt.Fprintln(os.Stderr, verifierUsage)
	return 2
}

// sandboxProfile makes the profile that the flags describe, for this process.
func sandboxProfile(name, image, network string, readable []string) (*shadow.SandboxProfile, error) {
	box, err := shadow.NewSandboxProfile(name, image, runtime.GOOS, os.Geteuid(), os.Getegid())
	if err == nil {
		err = box.AllowRead(readable...)
	}
	if err != nil {
		return nil, err
	}
	if name != shadow.SandboxUnshare && network != shadow.NetworkNone {
		return box, box.UseNamespaceHelper(network)
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	_ = box.UseLinkHelper(self) // Linked says why not
	if name != shadow.SandboxUnshare {
		return box, nil
	}
	return box, box.UseNamespaceHelper(network, self, "verifier", "sandbox-start")
}

// useLimits refuses a profile that cannot keep a candidate from using up this
// machine, unless the operator accepts that.
func useLimits(box *shadow.SandboxProfile, name string, unlimited bool) error {
	err := box.UseLimits()
	if err == nil {
		return nil
	}
	if unlimited {
		fmt.Fprintf(os.Stderr, "WARNING: --allow-no-limits is ON, and nothing limits the processors, memory and processes of a candidate: %v\n", err)
		return nil
	}
	return fmt.Errorf("--sandbox-profile %s cannot limit the processors, memory and processes of a candidate: %w. On Linux, start the worker in a cgroup of its own that is delegated to its user (systemd: Delegate=yes). Or use docker or podman, or accept it with --allow-no-limits", name, err)
}

// checkSandbox tries the profile that is named, or all of them, and says what
// this machine can do.
func checkSandbox(name, image, network string, readable []string, out io.Writer) int {
	names := []string{name}
	if name == "" {
		names = []string{shadow.SandboxDocker, shadow.SandboxPodman, shadow.SandboxUnshare, shadow.SandboxSeatbelt}
	}
	dir, err := os.MkdirTemp("", "seigo-sandbox-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer os.RemoveAll(dir)
	code := 1
	for _, n := range names {
		img, net, read := image, network, readable
		if name == "" && (n == shadow.SandboxUnshare || n == shadow.SandboxSeatbelt) {
			img = ""
			if n == shadow.SandboxSeatbelt {
				net = shadow.NetworkNone
			}
		} else if name == "" {
			net, read = shadow.NetworkNone, nil
		}
		box, err := sandboxProfile(n, img, net, read)
		var noLimits error
		if err == nil {
			noLimits = box.UseLimits()
			err = box.Check(context.Background(), dir)
		}
		if err != nil {
			fmt.Fprintf(out, "%-8s not available: %v\n", n, err)
			continue
		}
		code = 0
		fmt.Fprintf(out, "%-8s works: %s\n", n, box.Isolation())
		if noLimits != nil {
			fmt.Fprintf(out, "%-8s no limits: %v\n", "", noLimits)
		}
		if err := box.Linked(); err != nil {
			fmt.Fprintf(out, "%-8s no replay and no PostgreSQL copy: %v\n", "", err)
		} else {
			fmt.Fprintf(out, "%-8s can run a replay and use a PostgreSQL copy\n", "")
		}
	}
	return code
}

const unsandboxedWarning = `
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
WARNING: --allow-unsandboxed is ON. Candidate code runs as this worker's own
user. It can read the worker's key and could then sign that it passed, and it
can leave a process behind that watches later jobs. Use --sandbox with a fresh
container per command for code that you would not trust with that.
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
`

// checkWorkerHost refuses to run where a Seigo server's secrets are.
func checkWorkerHost(stateFlag string) error {
	for _, name := range []string{"SEIGO_DSN", "SEIGO_TOKEN", "SEIGO_AGENT_TOKEN", "SEIGO_OPERATOR_TOKEN", "SEIGO_NOTIFY_SECRET", "SEIGO_NOTIFY_INBOUND_SECRET", passphraseFileEnv, signerCommandEnv} {
		if os.Getenv(name) != "" {
			return fmt.Errorf("%s is set: a verifier must not hold credentials of the Seigo server", name)
		}
	}
	dir := statedir.Resolve(workDir(), resolveStateFlag(stateFlag)).Dir
	if _, err := os.Stat(filepath.Join(dir, proof.PrivateKeyFilename)); err == nil {
		return fmt.Errorf("%s holds a Seigo signing key: a verifier must run where there is none", dir)
	}
	return nil
}

func newWorkerKey(file string) (ed25519.PrivateKey, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	_, err = f.WriteString(base64.StdEncoding.EncodeToString(key.Seed()) + "\n")
	return key, errors.Join(err, f.Close())
}

func readWorkerKey(file string) (ed25519.PrivateKey, error) {
	info, err := os.Stat(file)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s can be read by others (mode %04o, want 0600)", file, info.Mode().Perm())
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s is not a key made by seigo verifier keygen or seigo evidence keygen", file)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// enrollWorker writes to the server's store. Whoever may do that is the
// server's operator.
func enrollWorker(verb, id, pub string, replaces uint64, stateFlag, dsn string) int {
	fail := func(code int, err error) int {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return code
	}
	key, err := base64.StdEncoding.DecodeString(pub)
	if verb == "enroll" && (err != nil || len(key) != ed25519.PublicKeySize) {
		return fail(2, errors.New("--public-key must be what seigo verifier keygen printed"))
	}
	res := statedir.Resolve(workDir(), resolveStateFlag(stateFlag))
	server, _, err := openIdentity(res.Dir)
	if err != nil {
		return fail(1, err)
	}
	ctx := context.Background()
	be, _, err := store.OpenBackend(ctx, res.Dir, resolveDSNFlag(dsn))
	if err != nil {
		return fail(1, err)
	}
	defer func() { _ = be.Close() }()
	st, ok := be.(store.Stage2Store)
	if !ok {
		return fail(1, errors.New("this store holds no enrollments"))
	}
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
	if verb == "revoke" {
		if _, exists, err := st.GetWorkloadEnrollment(ctx, shadow.VerifierPrefix+id); err != nil || !exists {
			return fail(1, errors.Join(fmt.Errorf("worker %s is not enrolled", id), err))
		}
		if err := st.RevokeWorkload(ctx, shadow.VerifierPrefix+id, now); err != nil {
			return fail(1, err)
		}
		fmt.Printf("revoked %s\n", id)
		return 0
	}
	row, err := st.UpsertWorkloadEnrollment(ctx, store.WorkloadEnrollmentRow{WorkloadID: shadow.VerifierPrefix + id, Profile: lease.ProfileSoftwareDPoP,
		JKT: lease.KeyThumbprint(key), AuthorityIncarnation: max(1, server.AuthorityIncarnation), UpdatedAt: now}, replaces)
	if errors.Is(err, store.ErrIncarnationConflict) {
		cur, _, _ := st.GetWorkloadEnrollment(ctx, shadow.VerifierPrefix+id)
		if cur != nil {
			err = fmt.Errorf("worker %s is enrolled with incarnation %d; pass --replaces %d to end that one", id, cur.Incarnation, cur.Incarnation)
		} else {
			err = fmt.Errorf("worker %s is not enrolled yet; leave --replaces out", id)
		}
	}
	if err != nil {
		return fail(1, err)
	}
	fmt.Printf("enrolled %s: start it with --incarnation %d\n", id, row.Incarnation)
	return 0
}

func serveWorker(w *shadow.Worker, listen, cert, key string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	l, err := net.Listen("tcp", listen)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	// Ending ctx also ends the candidate that is running.
	srv := &http.Server{Handler: w, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 64 << 10,
		BaseContext: func(net.Listener) context.Context { return ctx }, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
		_ = srv.Close() // whoever is still there
	}()
	fmt.Fprintf(os.Stderr, "Seigo verifier %s (incarnation %d) listening on %s\n", w.ID, w.Incarnation, l.Addr())
	if cert != "" {
		err = srv.ServeTLS(l, cert, key)
	} else {
		err = srv.Serve(l)
	}
	if !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	<-done
	return 0
}
