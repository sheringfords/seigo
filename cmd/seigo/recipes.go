package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/sheringfords/seigo/internal/protocol"
)

// recipeHarnesses are the values of seigo init --harness.
var recipeHarnesses = []string{"claude", "codex", "cursor", "openclaw", "t3code", "rex", "executor"}

// recipe wires one tool to a Seigo server. No recipe holds a token.
type recipe struct {
	// files go below the project. A recipe without any belongs in the user's
	// own settings, which Seigo does not touch.
	files []recipeFile
	text  string // to print
	next  []string
}

type recipeFile struct{ path, content string }

// newRecipe checks the address and the name first: they end up in scripts,
// JSON, TOML and TypeScript.
func newRecipe(harness, server, target string) (recipe, error) {
	if server == "" {
		server = "http://127.0.0.1:7700"
	}
	server = strings.TrimRight(server, "/")
	if target == "" {
		target = "default"
	}
	endpoint, err := protocol.ConnectConfig{ServerURL: server, Target: target}.Endpoint()
	if err != nil {
		return recipe{}, err
	}
	u, err := url.Parse(server)
	if err != nil || strings.ContainsAny(u.Host+u.Path, "\"'`$\\;&|<>(){}* \t\n") {
		return recipe{}, errors.New("the server's address has characters that do not belong in one")
	}
	r := recipe{text: renderHarnessSnippet(harness, server, target)}
	export := "Give the harness the agent's token in its environment: export SEIGO_TOKEN=<agent token>"
	switch harness {
	case "claude":
		_, body, _ := strings.Cut(r.text, "\n")
		r.files = []recipeFile{{".mcp.json", body}}
		r.next = []string{export, "Start Claude Code in this directory and allow the server when it asks."}
	case "codex":
		r.next = []string{export, "Add the text above to ~/.codex/config.toml and start Codex again."}
	case "t3code":
		r.next = []string{"In T3 Code, open Settings > Tools and add the server, or add the text above to ~/.t3/userdata/settings.json.",
			"T3 Code gives it to all of its agents. The variable SEIGO_TOKEN must be set where T3 Code's server runs."}
	case "rex":
		r.files = []recipeFile{{"seigo-rex.sh", r.text}}
		r.next = []string{"Put SEIGO_TOKEN=<operator token> into ~/.config/seigo/env and run: chmod 600 ~/.config/seigo/env",
			"Run: sh seigo-rex.sh   (it opens a window that shows what waits for approval)",
			"Rex runs terminals and does not connect tools. Wire the agent in it with --harness claude or codex."}
	case "executor":
		r.files = []recipeFile{{"seigo-executor/package.json", executorPackage}, {"seigo-executor/index.ts", executorApp(endpoint, u.Host)}}
		r.text = "// seigo-executor/package.json\n" + executorPackage + "\n// seigo-executor/index.ts\n" + executorApp(endpoint, u.Host)
		r.next = []string{`Put the version that "executor apps framework" prints into seigo-executor/package.json.`,
			"executor apps create --name Seigo --files ./seigo-executor   (it prints the app's ID)",
			"executor apps deploy --app <ID> --files ./seigo-executor",
			"Connect the app's account in Executor with the agent's token.",
			"Executor must reach the server: its cloud cannot reach a server on 127.0.0.1."}
	}
	r.next = append(r.next, fmt.Sprintf("The server needs a target named %q in seigo.yaml. Then check the way there: seigo doctor --verify-first-op", target))
	return r, nil
}

// write creates the recipe's files and refuses to change one that exists.
func (r recipe) write(dir string, out io.Writer) error {
	if len(r.files) == 0 {
		return errors.New("this recipe belongs in your own settings, not in the project: add the text above yourself")
	}
	for _, f := range r.files {
		if _, err := os.Lstat(filepath.Join(dir, f.path)); err == nil {
			return fmt.Errorf("%s exists: add the text above to it yourself", f.path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	for _, f := range r.files {
		name := filepath.Join(dir, f.path)
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			return err
		}
		file, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		_, err = io.WriteString(file, f.content)
		if err := errors.Join(err, file.Close()); err != nil {
			return err
		}
		fmt.Fprintf(out, "Created %s\n", name)
	}
	return nil
}

// t3Recipe follows T3 Code's docs/user/tools.md: mcpServers in its settings,
// with ${NAME} for a variable.
func t3Recipe(server, target string) string {
	body, _ := json.MarshalIndent(map[string]any{"mcpServers": map[string]any{"seigo-" + target: map[string]any{
		"command": "seigo",
		"args":    []string{"connect", "--stdio", "--server", server, "--target", target},
		"env":     map[string]string{"SEIGO_TOKEN": "${SEIGO_TOKEN}"},
	}}}, "", "  ")
	return "# T3 Code (~/.t3/userdata/settings.json, or Settings > Tools) — zero local target secrets:\n" + string(body) + "\n"
}

// rexRecipe follows Rex's CLI reference. rex new --env saves values with the
// terminal, so the token is read from a file inside it.
func rexRecipe(server string) string {
	return fmt.Sprintf(`#!/bin/sh
# Shows Seigo's runs in Rex: a window whose status (OSC 7501) says when a run
# waits for approval, failed, or has an unknown outcome.
# The file below holds SEIGO_TOKEN=<operator token>. Rex stores what is given
# with --env, so the token is read inside the window instead.
set -eu
env_file="${SEIGO_ENV_FILE:-$HOME/.config/seigo/env}"
[ -r "$env_file" ] || { echo "seigo-rex: $env_file is missing" >&2; exit 1; }
exec rex new seigo --cwd "$PWD" -- sh -c '. "$1"; export SEIGO_TOKEN; exec seigo watch --osc7501 --server "$2"' sh "$env_file" '%s'
`, server)
}

const executorPackage = `{
  "name": "seigo-executor",
  "private": true,
  "dependencies": {
    "apps": "0.0.1-beta.148",
    "@modelcontextprotocol/sdk": "1.32.1"
  }
}
`

// executorApp follows executor.sh/docs/build/import and /build/accounts.
func executorApp(endpoint, host string) string {
	return fmt.Sprintf(`// Tools of a Seigo target in Executor. Executor's programs call them, and
// Seigo decides on each call: policy, approval, lease and evidence. The same
// tool with the same arguments is the same operation to Seigo: a repeated call
// gets the recorded answer.
import { bearer, defineApp, defineProvider, object, secrets, string } from "apps";
import { mcpHealth, mcpRouter } from "apps/mcp";

const url = "%s";

const seigo = defineProvider({
  name: "Seigo",
  hosts: ["%s"],
  auth: {
    token: secrets({
      label: "Agent token",
      fields: object({ token: string({ description: "The Seigo agent token. Never an operator token." }) }),
      request: ({ token }) => [bearer(token)],
    }),
  },
  health: (check) => mcpHealth(check, { url, headers: check.account.headers() }),
});

export default defineApp({ app: { accounts: { seigo } } }, async ({ app, cache, signal }) => ({
  tools: await mcpRouter({
    url,
    account: app.accounts.seigo,
    headers: app.accounts.seigo.headers(),
    cache,
    signal,
  }),
}));
`, endpoint, host)
}
