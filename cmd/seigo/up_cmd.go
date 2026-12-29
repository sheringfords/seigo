package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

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

  --init-tokens  add a random token to that file for each agent and operator of
                 seigo.yaml that has none, and end; no token is printed`

// playbookURL is for people who have the program and not the repository.
const playbookURL = "https://github.com/sheringfords/seigo/blob/main/PLAYBOOK.md"

// cmdUp checks seigo.yaml, reads the tokens and serves. With --demo it shows
// the whole way instead.
func cmdUp(args []string) int {
	if slices.ContainsFunc(args, func(a string) bool { return strings.TrimLeft(a, "-") == "demo" && a != "demo" }) {
		fs := flag.NewFlagSet("up --demo", flag.ContinueOnError)
		fs.Usage = func() { fmt.Fprintln(os.Stderr, upUsage) }
		fs.Bool("demo", true, "")
		keep := fs.Bool("keep", false, "")
		port := fs.Int("port", 0, "")
		if err := fs.Parse(args); err != nil {
			return 2
		}
		if fs.NArg() != 0 || *port < 0 || *port > 65535 {
			fs.Usage()
			return 2
		}
		return cmdDemo(*keep, *port)
	}
	envPath, initTokens, serve, err := upFlags(args)
	if err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
		}
		fmt.Fprintln(os.Stderr, upUsage)
		return 2
	}
	given := envPath != ""
	if !given {
		if envPath, err = envfile.Default(); err != nil {
			return fail(err)
		}
	}
	path := filepath.Join(workDir(), config.DefaultConfigFile)
	cfg, err := config.Load(path)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(os.Stderr, "error: there is no %s here.\n  See Seigo work first:   seigo up --demo\n  Let your agent write it: %s\n  Start from an example:  seigo init\n", config.DefaultConfigFile, playbookURL)
		return 1
	}
	if err != nil {
		return fail(err)
	}
	if initTokens {
		if len(serve) > 0 {
			fmt.Fprintf(os.Stderr, "error: --init-tokens starts no server, so %s has no meaning\n", serve[0])
			return 2
		}
		var names []string
		if namesNobody(cfg) {
			names = missingEnv(defaultTokens)
		} else if len(cfg.AgentTokenEnv)+len(cfg.OperatorTokenEnv) == 0 {
			fmt.Fprintln(os.Stderr, "error: seigo.yaml names no agent or operator whose token is in the environment")
			return 1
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
			return fail(err)
		}
		for _, n := range added {
			fmt.Fprintf(os.Stderr, "Added %s to %s\n", n, envPath)
		}
		fmt.Fprintln(os.Stderr, "Every agent and operator has a token. Start Seigo: seigo up")
		return 0
	}
	if err := loadEnv(envPath, given); err != nil {
		return fail(err)
	}
	if err := firstTokens(cfg, envPath, serve); err != nil {
		return fail(err)
	}
	if _, _, err := cfg.Resolve(os.Getenv); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\nPut each in %s (chmod 600), or let Seigo make them: seigo up --init-tokens\n", err, envPath)
		return 1
	}
	e, err := config.Explain(path)
	if err != nil {
		return fail(err)
	}
	var missing []string
	for _, s := range e.Secrets {
		if s.Status == "missing" {
			missing = append(missing, fmt.Sprintf("%s (%s)", strings.TrimPrefix(s.Source, "env:"), s.For))
		}
	}
	if len(missing) > 0 {
		fmt.Fprintf(os.Stderr, "error: not set: %s\nPut each in %s (chmod 600)\n", strings.Join(missing, ", "), envPath)
		return 1
	}
	fmt.Fprintf(os.Stderr, "%s is valid. What it allows: seigo config explain\nWhat waits for you: seigo changes --server <url>\n", path)
	return cmdServe(serve)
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
