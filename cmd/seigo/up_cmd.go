package main

import (
	"cmp"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/envfile"
)

const upUsage = `usage: seigo up --demo [--keep] [--port <n>]
   or: seigo up [--env-file <file>] [seigo serve flags]
   or: seigo up --init-tokens [--env-file <file>]

  --demo         see it work: a server, an agent, a policy, a rehearsal and signed
                 evidence, all on this machine and removed again at the end
  --keep         with --demo: stay up with changes that wait for you, until Ctrl-C
  --port <n>     with --demo: the loopback port of the server (default: a free one)
  --env-file     tokens and credentials as NAME=value, mode 0600
                 (default ~/.config/seigo/env, if it exists)
  Without a principal in seigo.yaml, as after seigo init, the first start makes a
  token for "agent" and one for "operator" in that file.

  --json         print one JSON value: the address once the server takes calls, the
                 result of --demo or --init-tokens, or what is missing

  --init-tokens  add a random token to that file for each agent and operator of
                 seigo.yaml that has none, and end; no token is printed`

// playbookURL is for people who have the program and not the repository.
const playbookURL = "https://github.com/sheringfords/seigo/blob/main/PLAYBOOK.md"

// cmdUp checks seigo.yaml, reads the tokens and serves. With --demo it shows
// the whole way instead.
func cmdUp(args []string) int {
	a := newReply("up", upUsage, args)
	if slices.ContainsFunc(args, func(a string) bool { return strings.TrimLeft(a, "-") == "demo" && a != "demo" }) {
		fs := flag.NewFlagSet("up --demo", flag.ContinueOnError)
		fs.Usage = func() { fmt.Fprintln(os.Stderr, upUsage) }
		fs.Bool("demo", true, "")
		keep := fs.Bool("keep", false, "")
		port := fs.Int("port", 0, "")
		rest, ok := a.parse(fs, args)
		if !ok {
			return 2
		}
		if len(rest) != 0 || *port < 0 || *port > 65535 {
			if !a.json {
				fs.Usage()
				return 2
			}
			return a.wrong("seigo up --demo takes --keep and --port <0 to 65535>")
		}
		if a.json && *keep {
			return a.wrong("--keep waits for a person to decide, so it does not go with --json")
		}
		return cmdDemo(a, *keep, *port)
	}
	envPath, initTokens, rest, err := upFlags(args)
	if err != nil {
		if a.json {
			return a.wrong(err.Error())
		}
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
		}
		fmt.Fprintln(os.Stderr, upUsage)
		return 2
	}
	given := envPath != ""
	if !given {
		if envPath, err = envfile.Default(); err != nil {
			return a.failed(err, "")
		}
	}
	// What is only missing in the environment is for the person who has the secrets.
	lacks := func(text string, names []string) int {
		return a.fail(problem{Code: codeMissing, Error: text, Missing: names,
			NextAction: &nextAction{By: byPerson, Command: "seigo up --init-tokens", Why: "It makes the tokens. The credentials of the targets go into " + envPath + " by hand."}})
	}
	path := filepath.Join(workDir(), config.DefaultConfigFile)
	cfg, err := config.Load(path)
	if errors.Is(err, os.ErrNotExist) {
		return a.fail(problem{Code: codeNoConfig, Error: fmt.Sprintf("there is no %s here.\n  See Seigo work first:   seigo up --demo\n  Let your agent write it: %s\n  Start from an example:  seigo init", config.DefaultConfigFile, playbookURL),
			NextAction: &nextAction{By: byAgent, Command: "seigo init"}})
	}
	if err != nil {
		return a.failed(err, "")
	}
	if initTokens {
		if len(rest) > 0 {
			return a.wrong(fmt.Sprintf("--init-tokens starts no server, so %s has no meaning", rest[0]))
		}
		var names []string
		if namesNobody(cfg) {
			names = missingEnv(defaultTokens)
		} else if len(cfg.AgentTokenEnv)+len(cfg.OperatorTokenEnv) == 0 {
			return a.fail(problem{Code: codeFailed, Error: "seigo.yaml names no agent or operator whose token is in the environment"})
		}
		for _, m := range []map[string]string{cfg.AgentTokenEnv, cfg.OperatorTokenEnv} {
			for _, env := range m {
				if os.Getenv(env) == "" {
					names = append(names, env)
				}
			}
		}
		slices.Sort(names)
		added, err := envfile.AddTokens(envPath, names)
		if err != nil {
			return a.failed(err, "")
		}
		if a.json {
			a.print(struct {
				OK    bool     `json:"ok"`
				File  string   `json:"env_file"`
				Added []string `json:"added"` // names only
			}{true, envPath, append([]string{}, added...)})
			return 0
		}
		for _, n := range added {
			fmt.Fprintf(os.Stderr, "Added %s to %s\n", n, envPath)
		}
		fmt.Fprintln(os.Stderr, "Every agent and operator has a token. Start Seigo: seigo up")
		return 0
	}
	if err := loadEnv(envPath, given); err != nil {
		return a.failed(err, "")
	}
	if err := firstTokens(cfg, envPath, rest); err != nil {
		return a.failed(err, "")
	}
	if _, _, err := cfg.Resolve(os.Getenv); err != nil {
		var names []string
		for _, m := range []map[string]string{cfg.AgentTokenEnv, cfg.OperatorTokenEnv} {
			names = append(names, missingEnv(slices.Collect(maps.Values(m)))...)
		}
		slices.Sort(names)
		return lacks(fmt.Sprintf("%v\nPut each in %s (chmod 600), or let Seigo make them: seigo up --init-tokens", err, envPath), names)
	}
	e, err := config.Explain(path)
	if err != nil {
		return a.failed(err, "")
	}
	var missing, names []string
	for _, s := range e.Secrets {
		if s.Status == "missing" {
			name := strings.TrimPrefix(s.Source, "env:")
			names = append(names, name)
			missing = append(missing, fmt.Sprintf("%s (%s)", name, s.For))
		}
	}
	if len(missing) > 0 {
		return lacks(fmt.Sprintf("not set: %s\nPut each in %s (chmod 600)", strings.Join(missing, ", "), envPath), names)
	}
	fmt.Fprintf(os.Stderr, "%s is valid. What it allows: seigo config explain\nWhat waits for you: seigo changes --server <url>\n", path)
	if !a.json {
		return cmdServe(rest)
	}
	return a.serve(rest, path)
}

// serve is seigo up --json: one line of JSON once the server takes calls, or why it does
// not. The log goes to standard error.
func (a *reply) serve(args []string, config string) int {
	said, started := &firstError{to: a.stderr}, false
	code := serve(args, said, func(url string) {
		started = true
		a.print(struct {
			OK     bool   `json:"ok"`
			State  string `json:"state"`
			URL    string `json:"url"`
			Config string `json:"config"`
			PID    int    `json:"pid"`
		}{true, "listening", url, config, os.Getpid()})
	})
	if started || code == 0 {
		return code
	}
	p := problem{Code: codeFailed, Error: cmp.Or(said.line, "the server did not start; standard error says why"), ExitCode: code}
	if code == 2 {
		p.Code, p.NextAction = codeUsage, &nextAction{By: byAgent, Command: "seigo help serve"}
	}
	return a.fail(p)
}

// firstError passes a log on and keeps its first line that is about an error.
type firstError struct {
	to   io.Writer
	mu   sync.Mutex
	line string
}

var errorInLog = regexp.MustCompile(`(?m)^(?:error: |FAILED: |flag provided but not defined: |invalid value |.*level=ERROR msg=)(.*)$`)

func (f *firstError) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if m := errorInLog.FindStringSubmatch(string(p)); f.line == "" && m != nil {
		f.line = strings.TrimPrefix(strings.TrimPrefix(m[0], "error: "), "FAILED: ")
	}
	return f.to.Write(p)
}

// defaultTokens are what seigo serve reads if seigo.yaml names nobody.
var defaultTokens = []string{"SEIGO_AGENT_TOKEN", "SEIGO_OPERATOR_TOKEN"}

func namesNobody(cfg *config.Config) bool {
	return len(cfg.AgentTokens)+len(cfg.OperatorTokens)+len(cfg.AgentTokenEnv)+len(cfg.OperatorTokenEnv) == 0
}

func missingEnv(names []string) (out []string) {
	for _, n := range names {
		if os.Getenv(n) == "" {
			out = append(out, n)
		}
	}
	return out
}

// firstTokens gives a file that names no agent and no operator the two tokens that
// seigo serve needs. A file that names them is another matter: there a missing token
// is a mistake, and seigo up says which.
func firstTokens(cfg *config.Config, envPath string, serve []string) error {
	if !namesNobody(cfg) || slices.ContainsFunc(serve, func(a string) bool {
		name, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "=")
		return slices.Contains([]string{"agent-token", "agent-tokens", "operator-token", "operator-tokens", "insecure-local-dev"}, name)
	}) {
		return nil
	}
	added, err := envfile.AddTokens(envPath, missingEnv(defaultTokens))
	if err != nil || len(added) == 0 {
		return err
	}
	fmt.Fprintf(os.Stderr, "Made %s in %s, which only you can read. An agent gets its own token alone:\n  export SEIGO_TOKEN=$(sed -n 's/^SEIGO_AGENT_TOKEN=//p' %s)\n", strings.Join(added, " and "), envPath, shellQuote(envPath))
	return loadEnv(envPath, true)
}

// upFlags takes the flags of up itself and leaves the others to serve.
func upFlags(args []string) (envPath string, initTokens bool, rest []string, err error) {
	for i := 0; i < len(args); i++ {
		name, value, has := strings.Cut(args[i], "=")
		switch strings.TrimLeft(name, "-") {
		case "json": // cmdUp has seen it
		case "h", "help":
			return "", false, nil, flag.ErrHelp
		case "init-tokens":
			if has {
				return "", false, nil, errors.New("--init-tokens takes no value")
			}
			initTokens = true
		case "env-file":
			if !has {
				if i++; i == len(args) {
					return "", false, nil, errors.New("--env-file needs a file")
				}
				value = args[i]
			}
			if envPath = value; envPath == "" {
				return "", false, nil, errors.New("--env-file needs a file")
			}
		case "keep", "port":
			return "", false, nil, fmt.Errorf("%s goes with --demo", name)
		default:
			rest = append(rest, args[i])
		}
	}
	return envPath, initTokens, rest, nil
}
