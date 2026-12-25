package shadow

import (
	"bytes"
	"context"
	"crypto/tls"
	"debug/elf"
	"encoding/binary"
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

	"github.com/jackc/pgx/v5"
)

// A sandbox has no network. What a candidate needs from outside goes through
// Unix sockets in a directory that only its own command sees:
//
//	candidate -> 127.0.0.1:25432 -> helper -> db socket -> this worker -> its PostgreSQL
//	candidate <- 127.0.0.1:28080 <- helper <- serve socket <- this worker's replay
//
// The worker makes both sockets and only ever accepts on them. If it connected
// to a path that the candidate can write, a link there could lead it to any
// other socket of this machine.
const (
	linkDatabaseAddr = "127.0.0.1:25432"
	linkServeAddr    = "127.0.0.1:28080"
	linkDatabase     = "db"
	linkServe        = "serve"

	maxLinkConns   = 64
	maxStartup     = 10000 // as in PostgreSQL
	startupTimeout = 10 * time.Second
	// The relay opens at most maxLinkConns connections at once to the server,
	// and one per dialInterval after that. Each one costs the server a process
	// before the login limits it.
	dialInterval = 50 * time.Millisecond
	// maxSocketPath is what fits into a sockaddr_un on every system.
	maxSocketPath = 103
)

// relay accepts connections on a Unix socket until close.
type relay struct {
	l      net.Listener
	ctx    context.Context
	cancel context.CancelFunc
	slots  chan struct{}
	wg     sync.WaitGroup
}

func newRelay(ctx context.Context, socket string, handle func(context.Context, net.Conn)) (*relay, error) {
	if len(socket) > maxSocketPath {
		return nil, fmt.Errorf("%w: %d characters are too many for a socket's path: use a shorter --work-dir", errSandbox, len(socket))
	}
	l, err := net.Listen("unix", socket)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errSandbox, err)
	}
	r := &relay{l: l, slots: make(chan struct{}, maxLinkConns)}
	r.ctx, r.cancel = context.WithCancel(ctx)
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		for {
			select {
			case r.slots <- struct{}{}:
			case <-r.ctx.Done():
				return
			}
			c, err := l.Accept()
			if err != nil {
				return
			}
			r.wg.Add(1)
			go func() {
				defer r.wg.Done()
				defer func() { <-r.slots }()
				stop := context.AfterFunc(r.ctx, func() { _ = c.Close() })
				defer stop()
				defer c.Close()
				handle(r.ctx, c)
			}()
		}
	}()
	return r, nil
}

// close ends every connection and waits.
func (r *relay) close() {
	r.cancel()
	_ = r.l.Close()
	r.wg.Wait()
}

// pipe copies both ways until both are done, or one is broken.
func pipe(a, b net.Conn) {
	var wg sync.WaitGroup
	for _, d := range [][2]net.Conn{{a, b}, {b, a}} {
		wg.Go(func() {
			_, err := io.Copy(d[0], d[1])
			if w, ok := d[0].(interface{ CloseWrite() error }); ok && err == nil && w.CloseWrite() == nil {
				return
			}
			_, _ = a.Close(), b.Close()
		})
	}
	wg.Wait()
}

// databaseLink leads to one copy on the worker's PostgreSQL server, with the
// one login that was made for it.
type databaseLink struct {
	cfg *pgx.ConnConfig
	dsn string // what the candidate gets

	mu   sync.Mutex
	next time.Time // when the burst of connections would be used up
}

// maxDialBurst is how many connections may open without a pause: as many as
// the login of a copy may have.
const maxDialBurst = cloneConnections

// turn waits until one more connection to the server may open.
func (d *databaseLink) turn(ctx context.Context) error {
	d.mu.Lock()
	now := time.Now()
	if first := now.Add(-maxDialBurst * dialInterval); d.next.Before(first) {
		d.next = first
	}
	d.next = d.next.Add(dialInterval)
	wait := d.next.Sub(now)
	d.mu.Unlock()
	if wait <= 0 {
		return ctx.Err()
	}
	select {
	case <-time.After(wait):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// clientParams are the settings that a client may state when it connects. All
// others are refused, "options" too: some act before or right after the login,
// where no limit of the copy applies yet. post_auth_delay keeps a process of the
// server asleep.
var clientParams = []string{"user", "database", "application_name", "client_encoding", "datestyle", "intervalstyle", "timezone", "extra_float_digits",
	"search_path", "statement_timeout", "lock_timeout", "idle_in_transaction_session_timeout"}

func newDatabaseLink(copyDSN string) (*databaseLink, error) {
	_, u, cfg, err := parseDSN("the copy's address", copyDSN)
	if err != nil {
		return nil, err
	}
	inside, q := *u, u.Query()
	for k := range q { // how the worker reaches its server is not for the candidate
		if k != "connect_timeout" && !slices.Contains(clientParams, strings.ToLower(k)) {
			q.Del(k)
		}
	}
	q.Set("sslmode", "disable") // the relay does TLS where the worker's DSN asks for it
	inside.Host, inside.RawQuery = linkDatabaseAddr, q.Encode()
	return &databaseLink{cfg: cfg, dsn: inside.String()}, nil
}

// Request codes that PostgreSQL has in place of a protocol version.
const (
	pgCancel = 80877102
	pgSSL    = 80877103
	pgGSS    = 80877104
)

// serve is one connection of the candidate. The server may trust everybody on
// its host, so the candidate must not choose who it is.
func (d *databaseLink) serve(ctx context.Context, c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(startupTimeout))
	first, err := d.startup(c)
	if err != nil {
		if !errors.Is(err, io.EOF) {
			_, _ = c.Write(pgRefusal(err.Error()))
		}
		return
	}
	if d.turn(ctx) != nil {
		return
	}
	up, err := d.dial(ctx)
	if err != nil {
		_, _ = c.Write(pgRefusal("the verifier cannot reach its PostgreSQL server"))
		return
	}
	defer up.Close()
	stop := context.AfterFunc(ctx, func() { _ = up.Close() })
	defer stop()
	if _, err := up.Write(first); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	pipe(up, c)
}

// startup reads the packet that begins a session, and checks it.
func (d *databaseLink) startup(c net.Conn) ([]byte, error) {
	for range 3 { // at most one question each about SSL and GSS
		head := make([]byte, 8)
		if _, err := io.ReadFull(c, head); err != nil {
			return nil, io.EOF
		}
		n, code := binary.BigEndian.Uint32(head), binary.BigEndian.Uint32(head[4:])
		if n < 8 || n > maxStartup {
			return nil, errors.New("this is not a PostgreSQL client")
		}
		body := make([]byte, n-8)
		if _, err := io.ReadFull(c, body); err != nil {
			return nil, io.EOF
		}
		switch {
		case code == pgSSL || code == pgGSS:
			if _, err := c.Write([]byte("N")); err != nil {
				return nil, io.EOF
			}
			continue
		case code == pgCancel:
			// It names any process of the whole server, and the server checks no
			// login. statement_timeout ends a query that runs too long.
			return nil, errors.New("a query cannot be canceled through this connection")
		case code>>16 == 3:
			if err := d.allowed(body); err != nil {
				return nil, err
			}
		default:
			return nil, errors.New("unknown PostgreSQL protocol")
		}
		return append(head, body...), nil
	}
	return nil, errors.New("this is not a PostgreSQL client")
}

func (d *databaseLink) allowed(params []byte) error {
	refused := errors.New("only the login and the database in SEIGO_SHADOW_DATABASE can be used")
	seen := map[string]string{}
	for len(params) > 0 && params[0] != 0 {
		parts := bytes.SplitN(params, []byte{0}, 3)
		if len(parts) != 3 {
			return refused
		}
		k := string(parts[0])
		if _, twice := seen[k]; twice {
			return refused
		}
		if !slices.Contains(clientParams, strings.ToLower(k)) && !strings.HasPrefix(k, "_pq_.") {
			return fmt.Errorf("the connection parameter %q is not allowed", k)
		}
		seen[k], params = string(parts[1]), parts[2]
	}
	if len(params) != 1 || seen["user"] != d.cfg.User || seen["database"] != d.cfg.Database {
		return refused
	}
	return nil
}

// dial connects the way the worker's DSN says: with TLS or without, or the one
// if the other is not possible.
func (d *databaseLink) dial(ctx context.Context) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, startupTimeout)
	defer cancel()
	up, err := pgDial(ctx, d.cfg.Host, d.cfg.Port, d.cfg.TLSConfig)
	for _, f := range d.cfg.Fallbacks {
		if err == nil {
			break
		}
		up, err = pgDial(ctx, f.Host, f.Port, f.TLSConfig)
	}
	return up, err
}

func pgDial(ctx context.Context, host string, port uint16, conf *tls.Config) (net.Conn, error) {
	network, addr := "tcp", net.JoinHostPort(host, strconv.Itoa(int(port)))
	if filepath.IsAbs(host) {
		network, addr = "unix", filepath.Join(host, ".s.PGSQL."+strconv.Itoa(int(port)))
	}
	c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err != nil || conf == nil {
		return c, err
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	answer := []byte{0}
	if _, err = c.Write(binary.BigEndian.AppendUint32([]byte{0, 0, 0, 8}, pgSSL)); err == nil {
		_, err = io.ReadFull(c, answer)
	}
	if err == nil && answer[0] != 'S' {
		err = errors.New("the server has no TLS")
	}
	if err == nil {
		t := tls.Client(c, conf)
		if err = t.HandshakeContext(ctx); err == nil {
			return t, nil
		}
	}
	return nil, errors.Join(err, c.Close())
}

func pgRefusal(why string) []byte {
	fields := "SFATAL\x00VFATAL\x00C28000\x00Mseigo: " + why + "\x00\x00"
	return append(binary.BigEndian.AppendUint32([]byte{'E'}, uint32(4+len(fields))), fields...)
}

// CheckLinkHelper refuses a program that a container cannot start: it has the
// files of its image, and not this machine's libraries.
func CheckLinkHelper(program string) error {
	f, err := elf.Open(program)
	if err != nil {
		return errors.New("the relay into a container needs Linux")
	}
	defer f.Close()
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			return errors.New("the relay into a container needs a static build of seigo (CGO_ENABLED=0)")
		}
	}
	return nil
}

// LinkSandbox is the first program in a sandbox whose command needs something
// from outside, and runs that command beside itself: "db=/job/l/db
// serve=/job/l/serve -- python3 app.py". It runs as the candidate's user and
// holds no secret. Without a command it only tries the sockets. The result is
// the command's exit code.
func LinkSandbox(args []string) (int, error) {
	var db, serve string
	for len(args) > 0 && args[0] != "--" {
		kind, socket, _ := strings.Cut(args[0], "=")
		switch {
		case !filepath.IsAbs(socket):
			return 0, fmt.Errorf("%q names no socket", args[0])
		case kind == linkDatabase:
			db = socket
		case kind == linkServe:
			serve = socket
		default:
			return 0, fmt.Errorf("unknown link %q", kind)
		}
		args = args[1:]
	}
	if len(args) == 0 || db == "" && serve == "" {
		return 0, errors.New("want db=<socket> or serve=<socket>, -- and a command")
	}
	command := args[1:]
	if db != "" {
		c, err := net.Dial("unix", db)
		if err != nil {
			return 0, err
		}
		_ = c.Close()
		l, err := net.Listen("tcp", linkDatabaseAddr)
		if err != nil {
			return 0, err
		}
		go forward(l, db)
	}
	if len(command) == 0 {
		return 0, nil
	}
	cmd := exec.Command(command[0], command[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		return 127, nil
	}
	if serve != "" {
		go offer(serve, os.Getenv("SEIGO_SHADOW_ADDR_FILE"))
	}
	err := cmd.Wait()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0, nil
	case errors.As(err, &exit) && exit.ExitCode() >= 0:
		return exit.ExitCode(), nil
	}
	return 137, nil // killed
}

// forward gives every connection to l one to the socket.
func forward(l net.Listener, socket string) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			up, err := net.Dial("unix", socket)
			if err != nil {
				return
			}
			defer up.Close()
			pipe(up, c)
		}()
	}
}

// offer waits until the candidate listens, and then always has one connection
// to the worker open for the next request.
func offer(socket, addrFile string) {
	addr := ""
	for ; ; time.Sleep(50 * time.Millisecond) {
		// Where nobody else can bind a port, the one that it was told is safe.
		if addr = reportedAddr(addrFile); addr == "" {
			addr = linkServeAddr
		}
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			_ = c.Close()
			break
		}
	}
	for {
		c, err := net.Dial("unix", socket)
		if err != nil {
			return // the replay is over
		}
		first := make([]byte, 4096)
		n, err := c.Read(first)
		if err != nil {
			_ = c.Close()
			return
		}
		go func() {
			defer c.Close()
			app, err := net.Dial("tcp", addr)
			if err != nil {
				return
			}
			defer app.Close()
			if _, err := app.Write(first[:n]); err == nil {
				pipe(app, c)
			}
		}()
	}
}
