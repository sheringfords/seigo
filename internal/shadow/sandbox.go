package shadow

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/reconcile"
)

// The runtimes a SandboxProfile knows.
const (
	SandboxDocker   = "docker"
	SandboxPodman   = "podman"
	SandboxUnshare  = "unshare"
	SandboxSeatbelt = "seatbelt"
)

// The networks that the unshare profile knows. Both are a new network
// namespace without a way out of it.
const (
	NetworkNone     = "none"     // no interface is up
	NetworkLoopback = "loopback" // only 127.0.0.1 and ::1 of the namespace itself
)

// SandboxProfile runs each of a job's commands in isolation of its own: a new
// container, new Linux namespaces, or a process that macOS confines. It has no
// network. A replay, and one
// copy on the worker's PostgreSQL server, go through a relay; see link.go.
type SandboxProfile struct {
	runtime  string
	image    string
	uid, gid int
	// loopback, for unshare: programs in the sandbox can reach each other.
	loopback bool
	// readable, for unshare and seatbelt, are directories of this machine that a
	// command can read, besides those of the system.
	readable []string
	// limits, for unshare, are where each command gets a cgroup. nil: there are no
	// limits.
	limits *cgroups
	// landlock is the version of Landlock (ABI) that this kernel has, or 0.
	landlock int
	// helper is the program and arguments that end in StartSandbox.
	helper []string
	// linker is the seigo program that ends in LinkSandbox, or "": then noLink
	// says why there is no relay.
	linker string
	noLink error

	// Secrets are files of the worker that Check wants to be out of reach.
	Secrets []string
}

// UseNamespaceHelper sets how the unshare profile starts StartSandbox, and which
// network it gives.
func (p *SandboxProfile) UseNamespaceHelper(network string, helper ...string) error {
	switch {
	case p.runtime == SandboxSeatbelt:
		return errors.New("the seatbelt profile has no network at all")
	case p.runtime != SandboxUnshare:
		return fmt.Errorf("the %s profile always has a network of its own, with nothing but loopback", p.runtime)
	case network != NetworkNone && network != NetworkLoopback:
		return fmt.Errorf("unknown sandbox network %q: use none or loopback", network)
	case len(helper) == 0:
		return errors.New("the unshare profile needs its helper program")
	}
	p.loopback, p.helper, p.landlock = network == NetworkLoopback, helper, landlockABI()
	return nil
}

// UseLinkHelper lets commands use a relay. program is a build of seigo that
// runs inside the sandbox.
func (p *SandboxProfile) UseLinkHelper(program string) error {
	p.linker, p.noLink = "", nil
	switch {
	case p.container():
		p.noLink = CheckLinkHelper(program)
	case p.runtime == SandboxSeatbelt:
		p.noLink = errors.New("the seatbelt profile has no network of its own that a relay could serve")
	}
	if p.noLink == nil && !filepath.IsAbs(program) {
		p.noLink = fmt.Errorf("%q is not an absolute path", program)
	}
	if p.noLink == nil {
		p.linker = program
	}
	return p.noLink
}

// Linked is nil if the profile can run a replay and reach a PostgreSQL copy.
func (p *SandboxProfile) Linked() error {
	switch {
	case p.linker != "":
		return nil
	case p.noLink != nil:
		return p.noLink
	}
	return errors.New("it has no helper program")
}

// NewSandboxProfile checks the profile for a worker that runs as uid and gid
// on the system goos.
func NewSandboxProfile(runtime, image, goos string, uid, gid int) (*SandboxProfile, error) {
	switch runtime {
	case SandboxDocker, SandboxPodman:
		if image == "" || strings.HasPrefix(image, "-") || strings.ContainsFunc(image, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
			return nil, fmt.Errorf("the %s profile needs the name of an image that has the tools of the candidates", runtime)
		}
	case SandboxUnshare:
		if image != "" {
			return nil, errors.New("the unshare profile uses this machine's files, not an image")
		}
		if goos != "linux" {
			return nil, errors.New("the unshare profile needs Linux")
		}
	case SandboxSeatbelt:
		if image != "" {
			return nil, errors.New("the seatbelt profile uses this machine's files, not an image")
		}
		if goos != "darwin" {
			return nil, errors.New("the seatbelt profile needs macOS")
		}
	default:
		return nil, fmt.Errorf("unknown sandbox profile %q: use docker, podman, unshare or seatbelt", runtime)
	}
	if uid <= 0 || gid <= 0 {
		// Candidates run with this ID, and the files they get belong to it.
		return nil, errors.New("a sandbox profile needs a worker that does not run as root")
	}
	return &SandboxProfile{runtime: runtime, image: image, uid: uid, gid: gid}, nil
}

// AllowRead lets the commands of the unshare and seatbelt profiles read and execute what is
// in dirs, for tools that are not where the system keeps its own.
func (p *SandboxProfile) AllowRead(dirs ...string) error {
	for _, dir := range dirs {
		if p.container() {
			return fmt.Errorf("the %s profile takes its tools from the image", p.runtime)
		}
		if info, err := os.Stat(dir); err != nil || !filepath.IsAbs(dir) || !info.IsDir() {
			return errors.Join(fmt.Errorf("%q is not the absolute path of a directory", dir), err)
		}
		p.readable = append(p.readable, dir)
	}
	return nil
}

// container says that a container runtime makes the sandbox.
func (p *SandboxProfile) container() bool {
	return p.runtime == SandboxDocker || p.runtime == SandboxPodman
}

// UseLimits makes every command run with a limit on its processors, memory and
// processes. A container always has limits. The unshare profile needs a delegated
// cgroup, to which this process moves.
func (p *SandboxProfile) UseLimits() error {
	switch p.runtime {
	case SandboxDocker, SandboxPodman:
		return nil
	case SandboxSeatbelt:
		return errors.New("macOS has no limits that an ordinary user could set")
	}
	var err error
	p.limits, err = ownCgroups()
	return err
}

// Limited reports that no command can use up this machine.
func (p *SandboxProfile) Limited() bool { return p.container() || p.limits != nil }

// Isolation says in one line what the profile keeps from candidates on this
// machine, and what it does not.
func (p *SandboxProfile) Isolation() string {
	switch p.runtime {
	case SandboxUnshare:
		network := NetworkNone
		if p.loopback {
			network = NetworkLoopback
		}
		landlock := "no Landlock as a second barrier"
		if p.landlock > 0 {
			landlock = fmt.Sprintf("Landlock ABI %d", p.landlock)
		}
		limits := "2 processors, 512 MB and 256 processes for each command"
		if !p.Limited() {
			limits = "no limits: a command can use up this machine (serve needs --allow-no-limits)"
		}
		return "own network without a way out (" + network + "), own root directory that hides this machine's files and sockets, system call filter, " + landlock + "; " + limits
	case SandboxSeatbelt:
		return "no network and no sockets, hides this machine's files; no limits: a command can use up this machine and leave a process behind (serve needs --allow-no-limits)"
	}
	return "own network without a way out, hides this machine's files; 512 MB and 256 processes for each command"
}

// argv is the command that runs command in the directory work. A container is
// called name and sees work, the directories in mounts and the variables whose
// names are in env, and nothing else of this machine. links, if there are any,
// are the arguments of LinkSandbox.
func (p *SandboxProfile) argv(name, work string, mounts, env, links, command []string) []string {
	if len(links) > 0 {
		program := p.linker
		if p.container() {
			program = linkerInside
		}
		command = slices.Concat([]string{program, "verifier", "sandbox-link"}, links, []string{"--"}, command)
	}
	if p.runtime == SandboxUnshare {
		network, limits := NetworkNone, unlimited
		if p.loopback || len(links) > 0 {
			network = NetworkLoopback
		}
		if p.limits != nil {
			limits = "cgroup=" + filepath.Join(p.limits.dir, name)
		}
		a := append(slices.Clone(p.helper), network, limits)
		for _, dir := range append([]string{work}, mounts...) {
			a = append(a, "rw="+dir)
		}
		for _, dir := range p.readable {
			a = append(a, "ro="+dir)
		}
		if len(links) > 0 {
			a = append(a, "ro="+p.linker)
		}
		return append(append(a, "--"), command...)
	}
	if p.runtime == SandboxSeatbelt {
		return seatbeltArgv(append([]string{work}, mounts...), p.readable, command)
	}
	a := []string{p.runtime, "run", "--rm", "--name=" + name, "--pull=never", "--network=none", "--cap-drop=ALL",
		"--security-opt=no-new-privileges", "--read-only", "--tmpfs=/tmp:rw,nosuid,nodev,size=64m",
		"--pids-limit=256", "--memory=512m", "--memory-swap=512m", "--log-driver=none"}
	if p.runtime == SandboxPodman { // rootless: this user's ID stays what it is
		a = append(a, "--userns=keep-id")
	}
	a = append(a, fmt.Sprintf("--user=%d:%d", p.uid, p.gid))
	for _, dir := range append([]string{work}, mounts...) {
		a = append(a, "--mount=type=bind,source="+dir+",target="+dir)
	}
	if len(links) > 0 {
		a = append(a, "--mount=type=bind,source="+p.linker+",target="+linkerInside+",readonly")
	}
	a = append(a, "--workdir="+work, "--env=HOME=/tmp")
	for _, n := range env { // the value stays out of the process list
		a = append(a, "--env="+n)
	}
	// The image's own entry point must not get to interpret the command.
	return append(append(a, "--entrypoint="+command[0], p.image), command[1:]...)
}

// linkerInside is where a container finds the program with LinkSandbox.
const linkerInside = "/seigo-link"

// runtimeEnv is what the container runtime needs to find its images and its
// service. The candidate does not get it.
func (p *SandboxProfile) runtimeEnv() []string {
	if !p.container() {
		return nil
	}
	var env []string
	for _, n := range []string{"HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "CONTAINER_HOST"} {
		if v, ok := os.LookupEnv(n); ok {
			env = append(env, n+"="+v)
		}
	}
	return env
}

// sandboxed is one command, ready to start.
type sandboxed struct {
	argv, env []string
	addrFile  string        // for a replay: where the candidate may write its address
	requests  chan net.Conn // for a replay: connections that lead to the candidate
	end       []func() error
}

// close ends the container, then the relays, and removes the files.
func (s *sandboxed) close() error {
	var err error
	for _, f := range slices.Backward(s.end) {
		err = errors.Join(err, f())
	}
	return err
}

// prepare sets up what command needs. db, unless nil, is the PostgreSQL copy
// that it may use, and serve says that it will be sent requests.
func (p *SandboxProfile) prepare(ctx context.Context, command []string, work string, env []string, db *databaseLink, serve bool) (s *sandboxed, err error) {
	s = &sandboxed{env: slices.Clone(env)}
	defer func() {
		if err != nil {
			err = errors.Join(err, s.close())
		}
	}()
	var mounts, links []string
	dir := func(pattern string) (string, error) {
		d, err := os.MkdirTemp(filepath.Dir(work), pattern)
		if err != nil {
			return "", fmt.Errorf("%w: %w", errSandbox, err)
		}
		s.end = append(s.end, func() error { _ = removeAll(d); return nil })
		mounts = append(mounts, d)
		return d, nil
	}
	if db != nil || serve {
		if err := p.Linked(); err != nil {
			return s, fmt.Errorf("%w: no relay: %w", errSandbox, err)
		}
		d, err := dir("l*")
		if err != nil {
			return s, err
		}
		if db != nil {
			socket := filepath.Join(d, linkDatabase)
			r, err := newRelay(ctx, socket, db.serve)
			if err != nil {
				return s, err
			}
			s.end = append(s.end, func() error { r.close(); return nil })
			s.env, links = append(s.env, dbAccess{Driver: "postgres", Database: db.dsn}.env()...), append(links, linkDatabase+"="+socket)
		}
		if serve {
			socket := filepath.Join(d, linkServe)
			s.requests = make(chan net.Conn)
			r, err := newRelay(ctx, socket, handOver(s.requests))
			if err != nil {
				return s, err
			}
			s.end = append(s.end, func() error { r.close(); return nil })
			s.addrFile = filepath.Join(d, "addr")
			s.env = append(s.env, "SEIGO_SHADOW_ADDR="+linkServeAddr, "SEIGO_SHADOW_ADDR_FILE="+s.addrFile)
			links = append(links, linkServe+"="+socket)
		}
	}
	if !p.container() { // the usual HOME and TMPDIR are out of reach
		tmp, err := dir("seigo-tmp-*")
		if err != nil {
			return s, err
		}
		s.env = append(s.env, "HOME="+tmp, "TMPDIR="+tmp)
	}
	var names []string
	for _, kv := range s.env {
		n, v, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(n, "SEIGO_SHADOW_") || kv == noBytecode {
			names = append(names, n)
		}
		if n == "SEIGO_SHADOW_DATABASE" && filepath.IsAbs(v) { // a file, and what SQLite puts next to it
			mounts = append(mounts, filepath.Dir(v))
		}
	}
	suffix, err := randomHex(8)
	if err != nil {
		return s, err
	}
	name := "seigo-verifier-" + suffix
	s.argv, s.env = p.argv(name, work, mounts, names, links, command), append(s.env, p.runtimeEnv()...)
	s.end = append(s.end, func() error { return p.remove(ctx, name) })
	if p.limits != nil {
		if err := p.limits.create(name); err != nil {
			return s, err
		}
	}
	return s, nil
}

// handOver gives a connection to whoever asks for one next, and keeps it until
// that one closes it.
func handOver(to chan<- net.Conn) func(context.Context, net.Conn) {
	return func(ctx context.Context, c net.Conn) {
		done := make(chan struct{})
		select {
		case to <- &handedOver{Conn: c, done: sync.OnceFunc(func() { close(done) })}:
			select {
			case <-done:
			case <-ctx.Done():
			}
		case <-ctx.Done():
		}
	}
}

type handedOver struct {
	net.Conn
	done func()
}

func (h *handedOver) Close() error {
	defer h.done()
	return h.Conn.Close()
}

// run does what reconcile.RunVerification does, inside the sandbox.
func (p *SandboxProfile) run(ctx context.Context, command []string, work string, env []string, db *databaseLink, out *tail) (int, error) {
	s, err := p.prepare(ctx, command, work, env, db, false)
	if err != nil {
		return 0, err
	}
	code, err := reconcile.RunVerification(ctx, s.argv, work, s.env, out)
	return code, errors.Join(err, s.close())
}

// serve starts the candidate inside the sandbox for a replay.
func (p *SandboxProfile) serve(ctx context.Context, command []string, work string, env []string, db *databaseLink, out io.Writer) (*candidateServer, error) {
	s, err := p.prepare(ctx, command, work, env, db, true)
	if err != nil {
		return nil, err
	}
	served, err := reconcile.Serve(ctx, s.argv, work, s.env, out)
	if err != nil {
		return nil, errors.Join(errNotServing, s.close())
	}
	stop := func() error { return errors.Join(served.Stop(), s.close()) }
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		select {
		case c := <-s.requests:
			return c, nil
		case <-served.Exited:
			return nil, errStopped
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	// The first connection comes when the candidate listens.
	ready, cancel := context.WithTimeout(ctx, serveStartup)
	defer cancel()
	first, err := dial(ready, "", "")
	if err != nil {
		return nil, errors.Join(errNotServing, stop())
	}
	firsts := make(chan net.Conn, 1)
	firsts <- first
	return &candidateServer{base: "http://" + linkServeAddr, exited: served.Exited, stop: stop,
		dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			select {
			case c := <-firsts:
				return c, nil
			default:
				return dial(ctx, network, addr)
			}
		}}, nil
}

// remove ends the container, which killing the program that started it does not, or
// the cgroup.
func (p *SandboxProfile) remove(ctx context.Context, name string) error {
	if p.limits != nil {
		return p.limits.remove(name)
	}
	if !p.container() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, p.runtime, "rm", "--force", "--volumes", name)
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH")}, p.runtimeEnv()...)
	raw, err := cmd.CombinedOutput()
	said := strings.ToLower(string(raw))
	if err == nil || strings.Contains(said, "no such container") || strings.Contains(said, "no container with") || strings.Contains(said, "already in progress") {
		return nil
	}
	return fmt.Errorf("%w: %s may still run: %s", errSandbox, name, bytes.TrimSpace(raw))
}

// errSandbox is a problem of the worker, not of the candidate.
var errSandbox = errors.New("the sandbox failed")

// Check runs a command that does nothing, so that a missing runtime, image or
// kernel permission shows before the first job.
func (p *SandboxProfile) Check(ctx context.Context, dir string) error {
	if p.runtime == SandboxUnshare && len(p.helper) == 0 {
		return errors.New("the unshare profile has no helper program") // UseNamespaceHelper was not called
	}
	if strings.ContainsAny(dir, ",\"\n") {
		return errors.New("a sandbox profile needs a --work-dir without commas and quotes in its name")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if err := p.start(ctx, dir); err != nil {
		return err
	}
	if err := p.tryLink(ctx, dir); err != nil {
		p.linker, p.noLink = "", err
	}
	if p.container() {
		return nil
	}
	for _, file := range p.Secrets {
		if code, err := p.run(ctx, []string{"cat", file}, dir, nil, nil, &tail{}); err != nil || code == 0 {
			return errors.Join(fmt.Errorf("candidates could read %s: keep it out of the directories that they need", file), err)
		}
	}
	return nil
}

// tryLink starts the helper without a command, so that it only tries to reach
// this worker. Without it, the profile still runs what needs no relay.
func (p *SandboxProfile) tryLink(ctx context.Context, dir string) error {
	if err := p.Linked(); err != nil {
		return err
	}
	job, err := os.MkdirTemp(dir, "seigo-worker-*") // as deep as a real one
	if err != nil {
		return err
	}
	defer func() { _ = removeAll(job) }()
	work := filepath.Join(job, "command")
	if err := os.Mkdir(work, 0o700); err != nil {
		return err
	}
	link, err := newDatabaseLink("postgres://nobody@127.0.0.1/nothing")
	if err != nil {
		return err
	}
	out := &tail{}
	if code, err := p.run(ctx, nil, work, nil, link, out); err != nil || code != 0 {
		return errors.Join(fmt.Errorf("the relay does not start in the sandbox (exit status %d): %s", code, strings.TrimSpace(string(out.b))), err)
	}
	return nil
}

func (p *SandboxProfile) start(ctx context.Context, dir string) error {
	out := &tail{}
	code, err := p.run(ctx, []string{"true"}, dir, nil, nil, out)
	// 126 and 127: the container started, but the image has no "true".
	if err == nil && (code == 0 || p.container() && (code == 126 || code == 127)) {
		return nil
	}
	why := strings.TrimSpace(string(out.b))
	if why == "" {
		why = "exit status " + strconv.Itoa(code)
	}
	return errors.Join(fmt.Errorf("%s cannot start a sandbox: %s", p.runtime, why), err)
}
