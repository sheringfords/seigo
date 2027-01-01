package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/ifc"
	"github.com/sheringfords/seigo/internal/server"
)

// What seigo serve checks before it opens a listener, makes a key or starts a
// worker. No message here holds the value of a token.

// loopbackIP reports whether addr binds a loopback IP address. A host name is
// not one, localhost included: what it resolves to is decided elsewhere.
func loopbackIP(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// exposure is how the server can be reached.
type exposure struct {
	listen           string
	tls, mtls        bool
	trustUpstreamTLS bool
	insecureLocalDev bool
}

// check refuses a listener that would carry tokens in clear text, and a server
// without authentication that others could reach.
func (e exposure) check() error {
	loopback := loopbackIP(e.listen)
	if e.insecureLocalDev {
		if !loopback {
			return fmt.Errorf("--insecure-local-dev needs a loopback IP address such as 127.0.0.1:7700, and --listen is %q: without tokens everybody who reaches the server is an operator", e.listen)
		}
		if e.mtls || e.trustUpstreamTLS {
			return errors.New("--insecure-local-dev turns authentication off, so it does not go with --mtls-client-ca or --trust-upstream-tls")
		}
	}
	if !loopback && !e.tls && !e.trustUpstreamTLS {
		return fmt.Errorf("refusing to listen on %q without TLS, because tokens would travel in clear text: pass --tls-cert and --tls-key, or a loopback IP address, or --trust-upstream-tls if a proxy in front ends TLS and nothing else can reach this address", e.listen)
	}
	return nil
}

func (e exposure) warn(w io.Writer) {
	if !loopbackIP(e.listen) && !e.tls && e.trustUpstreamTLS {
		fmt.Fprintf(w, "warning: --trust-upstream-tls: %s speaks plain HTTP. Seigo takes your word that a proxy in front ends TLS and that nothing else reaches this address. It does not check this, and it ignores X-Forwarded-* headers\n", e.listen)
	}
	if e.insecureLocalDev {
		fmt.Fprint(w, insecureLocalDevWarning)
	}
}

const insecureLocalDevWarning = `
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
WARNING: --insecure-local-dev is ON. There is no authentication: every process
on this machine that reaches the port is an OPERATOR and can approve its own
calls. The policy of each target still applies. Never use this with a real
credential, or on a machine that you share.
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
`

// tokenFlags are the serve flags whose value is a secret.
var tokenFlags = []string{"agent-token", "agent-tokens", "operator-token", "operator-tokens", "notify-secret", "notify-inbound-secret"}

// warnSecretFlags names the flags that put a secret on the command line.
func warnSecretFlags(fs *flag.FlagSet, dsn string, w io.Writer) {
	var used []string
	fs.Visit(func(f *flag.Flag) {
		if slices.Contains(tokenFlags, f.Name) && f.Value.String() != "" {
			used = append(used, "--"+f.Name)
		}
	})
	if dsnHasPassword(dsn) {
		used = append(used, "--dsn")
	}
	if len(used) > 0 {
		fmt.Fprintf(w, "warning: %s: a secret on the command line can be read by every user of this machine (ps) and stays in the shell history. Use environment variables, or a file with mode 0600 and seigo up --env-file\n", strings.Join(used, ", "))
	}
}

func dsnHasPassword(dsn string) bool {
	if u, err := url.Parse(dsn); err == nil && u.User != nil {
		_, has := u.User.Password()
		return has
	}
	return strings.Contains(strings.ToLower(dsn), "password=")
}

// tokenProblem says why nobody could use the token, or "".
func tokenProblem(tok string) string {
	switch {
	case strings.TrimSpace(tok) == "":
		return "is blank"
	case strings.HasPrefix(tok, "REPLACE_WITH_"):
		return "is the placeholder of a template, which anybody can guess: make one with openssl rand -hex 24"
	case strings.HasPrefix(tok, ifc.ChildTokenPrefix):
		return "starts with " + ifc.ChildTokenPrefix + ", which is reserved for child scopes"
	case strings.ContainsFunc(tok, func(r rune) bool { return r <= ' ' || r > '~' }):
		return "has a space or a character that an Authorization header cannot carry"
	}
	return ""
}

// serveTokens collects who may call the server: from seigo.yaml, the flags and
// the environment. A token that is missing where one is named, that nobody could
// use, or that two principals share is an error.
func serveTokens(cfg *config.Config, agent, agents, operator, operators string) (server.AuthConfig, error) {
	auth := server.AuthConfig{AgentTokens: map[string]string{}, OperatorTokens: map[string]string{}}
	fromFileA, fromFileO, err := cfg.Resolve(os.Getenv)
	if err != nil {
		return auth, err
	}
	var bad []error
	owner := map[string]string{} // token -> "agent x"
	roles := map[string]string{} // principal -> role
	add := func(role, name, tok string) {
		name, tok = strings.TrimSpace(name), strings.TrimSpace(tok)
		who := role + " " + name
		if name == "" {
			bad = append(bad, fmt.Errorf("an %s token has no principal name", role))
			return
		}
		if p := tokenProblem(tok); p != "" {
			bad = append(bad, fmt.Errorf("the token of %s %s", who, p))
			return
		}
		if old, ok := owner[tok]; ok && old != who {
			bad = append(bad, fmt.Errorf("%s and %s have the same token: nobody could tell them apart", old, who))
			return
		}
		if old, ok := roles[name]; ok && old != role {
			bad = append(bad, fmt.Errorf("%q is an agent and an operator: it could approve its own calls", name))
			return
		}
		owner[tok], roles[name] = who, role
		if role == server.RoleAgent {
			auth.AgentTokens[tok] = name
		} else {
			auth.OperatorTokens[tok] = name
		}
	}
	collect := func(role string, file, fileEnv map[string]string, one, env, many string) {
		for n, tok := range file {
			add(role, n, tok)
		}
		if one != "" {
			add(role, role, one)
		} else if v := os.Getenv(env); v != "" && !namesEnv(fileEnv, env) {
			add(role, role, v)
		}
		for _, entry := range splitCSV(many) {
			n, tok, ok := strings.Cut(entry, ":")
			if !ok {
				bad = append(bad, fmt.Errorf("--%s-tokens: an entry is not name:token", role))
				continue
			}
			add(role, n, tok)
		}
	}
	collect(server.RoleAgent, fromFileA, cfg.AgentTokenEnv, agent, "SEIGO_AGENT_TOKEN", agents)
	collect(server.RoleOperator, fromFileO, cfg.OperatorTokenEnv, operator, "SEIGO_OPERATOR_TOKEN", operators)
	if tok := strings.TrimSpace(os.Getenv("SEIGO_METRICS_TOKEN")); tok != "" {
		if p := tokenProblem(tok); p != "" {
			bad = append(bad, fmt.Errorf("SEIGO_METRICS_TOKEN %s", p))
		} else if who, taken := owner[tok]; taken {
			bad = append(bad, fmt.Errorf("SEIGO_METRICS_TOKEN is the token of %s: a scraper could then do what %s can", who, who))
		}
		auth.MetricsToken = tok
	}
	return auth, errors.Join(bad...)
}

// serveSecrets are the values that the log of the server must never have.
func serveSecrets(auth server.AuthConfig, more ...string) []string {
	secrets := append([]string{auth.MetricsToken, os.Getenv("SEIGO_NOTIFY_SECRET"), os.Getenv("SEIGO_NOTIFY_INBOUND_SECRET")}, more...)
	secrets = slices.AppendSeq(secrets, maps.Keys(auth.AgentTokens))
	return slices.AppendSeq(secrets, maps.Keys(auth.OperatorTokens))
}

// namesEnv reports whether seigo.yaml says itself whose token the variable holds.
func namesEnv(tokens map[string]string, env string) bool {
	for _, v := range tokens {
		if v == env {
			return true
		}
	}
	return false
}

// requireRoles refuses a server on which nobody could act as an agent, or
// nobody as an operator. A client certificate does not take the place of a
// token.
func requireRoles(auth server.AuthConfig, insecureLocalDev bool) error {
	if insecureLocalDev {
		if len(auth.AgentTokens)+len(auth.OperatorTokens) > 0 {
			return errors.New("--insecure-local-dev is for a server without tokens, and tokens are configured: remove one or the other")
		}
		return nil
	}
	var missing []string
	need := func(role, env string, tokens map[string]string) {
		if len(tokens) == 0 {
			missing = append(missing, fmt.Sprintf("no %s token is set (%s, or name:token pairs)", role, env))
			return
		}
		for _, name := range tokens {
			if len(auth.PrincipalTenants) == 0 || auth.PrincipalTenants[name] != "" {
				return
			}
		}
		missing = append(missing, fmt.Sprintf("principal_tenants binds no %s, so every request of that role would be refused", role))
	}
	need(server.RoleAgent, "SEIGO_AGENT_TOKEN", auth.AgentTokens)
	need(server.RoleOperator, "SEIGO_OPERATOR_TOKEN", auth.OperatorTokens)
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("refusing to start: %s. Agents and operators need different tokens (openssl rand -hex 24). To try Seigo out on this machine without any: --insecure-local-dev", strings.Join(missing, "; "))
}

// requireAuthorityCheckpoint enforces --authority-checkpoint in production mode
// (non-loopback listener without --insecure-local-dev) so a restored database is
// detected on startup instead of silently replaying old calls.
func requireAuthorityCheckpoint(listen, checkpointPath string, insecureLocalDev, allowNoCheckpoint bool) error {
	if insecureLocalDev || loopbackIP(listen) || strings.TrimSpace(checkpointPath) != "" || allowNoCheckpoint {
		return nil
	}
	return fmt.Errorf("refusing to listen on %q without --authority-checkpoint: pass --authority-checkpoint <file> outside the state directory (and outside database backups) so restored backups are detected, or --unsafe-no-authority-checkpoint to disable restore detection", listen)
}

// statePath follows p the way the system does, one name at a time, also where
// nothing exists yet. It returns where p leads, and every path on the way there:
// the directories, and the symbolic links in them. Whoever can replace one of
// those can give the server another state directory.
func statePath(p string) (resolved string, passed []string, err error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", nil, err
	}
	const sep = string(filepath.Separator)
	cur, rest, links := sep, strings.Split(abs, sep), 0
	for len(rest) > 0 {
		name := rest[0]
		rest = rest[1:]
		switch name {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			continue
		}
		passed = append(passed, cur)
		next := filepath.Join(cur, name)
		info, err := os.Lstat(next)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", nil, err
		}
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			cur = next
			continue
		}
		if links++; links > 64 {
			return "", nil, errors.New("too many symbolic links")
		}
		target, err := os.Readlink(next)
		if err != nil {
			return "", nil, err
		}
		passed = append(passed, next)
		if filepath.IsAbs(target) {
			cur = sep
		}
		rest = append(strings.Split(target, sep), rest...)
	}
	return cur, passed, nil
}

// checkStateDir refuses a state directory that an agent OS user can write to, or
// that sits inside a .git directory, unless --insecure-local-dev or
// --unsafe-allow-shared-state-dir is passed.
func checkStateDir(stateDir, agentUser string, serverUID int, insecureLocalDev, allowShared bool) error {
	if insecureLocalDev || allowShared {
		return nil
	}
	clean := filepath.Clean(stateDir)
	resolved, passed, err := statePath(clean)
	if err != nil {
		return fmt.Errorf("refusing to use state directory %q, because its path cannot be followed: %w", stateDir, err)
	}
	for _, candidate := range append([]string{clean, resolved}, passed...) {
		for _, seg := range strings.Split(candidate, string(filepath.Separator)) {
			if seg == ".git" {
				return fmt.Errorf("refusing to use state directory %q inside a .git directory: set --state to a directory outside the workspace (or pass --unsafe-allow-shared-state-dir)", stateDir)
			}
		}
	}
	agentUID := -1
	if strings.TrimSpace(agentUser) != "" {
		uid, err := resolveUID(agentUser)
		if err != nil {
			return err
		}
		agentUID = uid
		if serverUID >= 0 && agentUID == serverUID {
			return fmt.Errorf("refusing to start: --agent-uid %s matches this server's uid %d, so the agent OS user can write the state directory and signing key (run Seigo as a separate OS user, or pass --unsafe-allow-shared-state-dir)", agentUser, serverUID)
		}
	}
	if info, err := os.Stat(resolved); err == nil {
		mode := info.Mode().Perm()
		if mode&0o022 != 0 {
			return fmt.Errorf("refusing to use state directory %q with mode %04o (group- or world-writable): chmod 0700 %s (or pass --unsafe-allow-shared-state-dir)", stateDir, mode, stateDir)
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && agentUID >= 0 && int(st.Uid) == agentUID {
			return fmt.Errorf("refusing to use state directory %q owned by agent uid %d: chown to the server user and chmod 0700 (or pass --unsafe-allow-shared-state-dir)", stateDir, agentUID)
		}
	}
	// Whoever can write to a directory above can put another one in the place.
	for _, p := range passed {
		info, err := os.Lstat(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return fmt.Errorf("refusing to use state directory %q: cannot check its ancestor: %w", stateDir, err)
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && agentUID >= 0 && int(st.Uid) == agentUID {
			return fmt.Errorf("refusing to use state directory %q: its ancestor %q is owned by agent uid %d (or pass --unsafe-allow-shared-state-dir)", stateDir, p, agentUID)
		}
		if mode := info.Mode(); mode.IsDir() && mode&os.ModeSticky == 0 && mode.Perm()&0o022 != 0 {
			return fmt.Errorf("refusing to use state directory %q: its ancestor %q has mode %04o, so others can replace what is in it: chmod go-w %s (or pass --unsafe-allow-shared-state-dir)", stateDir, p, mode.Perm(), p)
		}
	}
	if keyInfo, err := os.Stat(filepath.Join(resolved, "signing.key")); err == nil {
		mode := keyInfo.Mode().Perm()
		if mode&0o077 != 0 {
			return fmt.Errorf("refusing to use signing key in %q with mode %04o: chmod 0600 (or pass --unsafe-allow-shared-state-dir)", stateDir, mode)
		}
		if st, ok := keyInfo.Sys().(*syscall.Stat_t); ok && agentUID >= 0 && int(st.Uid) == agentUID {
			return fmt.Errorf("refusing to use signing key in %q owned by agent uid %d (or pass --unsafe-allow-shared-state-dir)", stateDir, agentUID)
		}
	}
	return nil
}

func resolveUID(agentUser string) (int, error) {
	if uid, err := strconv.Atoi(agentUser); err == nil {
		return uid, nil
	}
	u, err := user.Lookup(agentUser)
	if err != nil {
		return -1, fmt.Errorf("--agent-uid: there is no user %q here; give the numeric uid", agentUser)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return -1, fmt.Errorf("--agent-uid: invalid uid for %q", agentUser)
	}
	return uid, nil
}

// warnSharedUser tells the operator what is known about the OS user of the
// agents. Seigo cannot see it: a request does not carry the UID of its sender.
func warnSharedUser(agentUser string, uid int, w io.Writer) error {
	const why = "a process of the same user can read this server's tokens, key and environment, whatever the file modes are"
	if agentUser == "" {
		fmt.Fprintf(w, "warning: it is not verified that agents run as another OS user than this server (uid %d): %s. Run Seigo as a user or on a host of its own, and name the agents' user with --agent-uid\n", uid, why)
		return nil
	}
	agent, err := strconv.Atoi(agentUser)
	if err != nil {
		u, lookupErr := user.Lookup(agentUser)
		if lookupErr != nil {
			return fmt.Errorf("--agent-uid: there is no user %q here; give the numeric uid", agentUser)
		}
		agentUser = u.Uid
		if agent, err = strconv.Atoi(u.Uid); err != nil {
			agent = -1
		}
	}
	switch {
	case uid < 0 || agent < 0:
		fmt.Fprintf(w, "warning: OS users cannot be compared on this system, so it is not verified that agents run as another user than this server: %s\n", why)
	case agent == uid:
		fmt.Fprintf(w, "warning: agents and this server share uid %d: %s. Nothing separates the agent from the operator here\n", uid, why)
	case agent == 0:
		fmt.Fprintln(w, "warning: agents run as root (--agent-uid 0), which can read everything that this server can")
	}
	return nil
}
