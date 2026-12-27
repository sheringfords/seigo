package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/shadow"
)

const shadowUsage = `usage:
  seigo shadow create --app <app> [--surfaces code,database,api] [--scope repo:<app>/path ...] [--git-remote]
  seigo shadow changes <session> <file.sql>...      (sessions without migration files)
  seigo shadow verify <session>                     (operators only, when the app has a verify command)
  seigo shadow evidence <session> <bundle.json>     (from seigo evidence sign)
  seigo shadow promote --witness <signature> <session>
                                                    (stewards only; the witness that you looked at, from seigo shadow
                                                    status. Continuing a started promotion needs none)
  seigo shadow settle <session>                     (stewards only; ends a promotion that cannot finish, as it stands)
  seigo shadow replay <session>                     (operators only; needs replay in the app's configuration)
  seigo shadow status [<session>]
  seigo shadow discard <session>
  seigo shadow traffic --app <app>                  (operators only)
  seigo shadow disengage (--session <id> | --run <id> --app <app> | --app <app>) --reason <code> [--note <text>] [--repro <file.json>]
  seigo shadow rule --kind sql|api|mcp_tool|replay [--spec <file.json>] [--mode observe|enforce] <disengagement>
  seigo shadow rules --app <app>
  seigo shadow rule-summary --app <app>             (what the rules caught, and interventions per 100 promotions)
  seigo shadow rule-mode --mode observe|enforce <rule>
                                                    (observe: count what the rule matches, refuse nothing)
  seigo shadow catches <rule>                       (operators only; what the rule matched, newest first)
  seigo shadow false-reject --catch <id> <rule>     (record that the rule should not have matched; sends nothing)
  seigo shadow retire-rule <rule>                   (disengage, rule, rule-mode, false-reject and retire-rule: stewards only)
  seigo shadow refresh-template --app <app> [--config <seigo.yaml>]
                                                    (for branch provider pg_template: makes the golden template from
                                                    production; runs here and not on the server, with the DSNs of the file)
  seigo shadow check-receipt --public-key <signing.pub> [--allow-partial] <session-or-receipt.json>

The server is --server or SEIGO_SERVER (default http://127.0.0.1:7700).
The bearer token is read from SEIGO_TOKEN.`

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func defaultServer() string {
	if s := os.Getenv("SEIGO_SERVER"); s != "" {
		return s
	}
	return "http://127.0.0.1:7700"
}

// cmdShadow is a thin client of /v1/shadow. Exit codes: 0 done, 1 refused or
// failed, 2 usage.
func cmdShadow(args []string) int { return runShadowCmd(args, os.Stdout, os.Stderr) }

func runShadowCmd(args []string, stdout, stderr io.Writer) int {
	usage := func() int { fmt.Fprintln(stderr, shadowUsage); return 2 }
	if len(args) == 0 {
		return usage()
	}
	verb := args[0]
	fs := flag.NewFlagSet("shadow "+verb, flag.ContinueOnError)
	fs.SetOutput(stderr)
	base := fs.String("server", defaultServer(), "Seigo server URL (or set SEIGO_SERVER)")
	app := fs.String("app", "", "shadow app name (create)")
	surfaces := fs.String("surfaces", "", "comma-separated subset of code,database,api (create; default all configured)")
	pubKey := fs.String("public-key", "", "trusted Seigo public key PEM (check-receipt)")
	allowPartial := fs.Bool("allow-partial", false, "accept the receipt of a promotion in which an API call failed (check-receipt)")
	session := fs.String("session", "", "the rejected session (disengage)")
	run := fs.String("run", "", "the run to deny, if it still waits for approval (disengage)")
	reason := fs.String("reason", "", "reason code, lower_case (disengage)")
	note := fs.String("note", "", "explanation for people (disengage)")
	repro := fs.String("repro", "", "JSON file with repro_payload (disengage; default: what the session or run did)")
	kind := fs.String("kind", "", "sql, api, mcp_tool or replay (rule)")
	mode := fs.String("mode", "", "observe or enforce (rule, default enforce; rule-mode)")
	catch := fs.String("catch", "", "ID of what the rule matched, from seigo shadow catches (false-reject)")
	spec := fs.String("spec", "", "JSON file that says what the rule forbids (rule; default: taken from the disengagement)")
	gitRemote := fs.Bool("git-remote", false, "take the code by git push instead of a local clone (create)")
	witness := fs.String("witness", "", "signature of the witness that you looked at (promote)")
	configFile := fs.String("config", filepath.Join(workDir(), config.DefaultConfigFile), "seigo.yaml (refresh-template)")
	var scopes listFlag
	fs.Var(&scopes, "scope", "write scope, repeatable (create)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	rest := fs.Args()
	var headers []string
	if *witness != "" {
		headers = []string{seenWitness, *witness}
	}
	api := func(method, path string, body any) int {
		return shadowCall(strings.TrimRight(*base, "/")+"/v1/shadow"+path, method, body, stdout, stderr, headers...)
	}
	call := func(method, path string, body any) int { return api(method, "/sessions"+path, body) }
	// file reads the optional JSON file of a flag into req[key].
	file := func(name, key string, req map[string]any) bool {
		if name == "" {
			return true
		}
		raw, err := os.ReadFile(name)
		if err == nil && !json.Valid(raw) {
			err = fmt.Errorf("%s is not JSON", name)
		}
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return false
		}
		req[key] = json.RawMessage(raw)
		return true
	}
	one := func(method, suffix string, body any) int {
		return call(method, "/"+url.PathEscape(rest[0])+suffix, body)
	}
	switch {
	case verb == "create" && *app != "" && len(rest) == 0:
		req := shadow.CreateRequest{App: *app, WriteScopes: scopes, GitRemote: *gitRemote}
		if *surfaces != "" {
			req.Surfaces = &shadow.Surfaces{}
			for _, s := range strings.Split(*surfaces, ",") {
				switch strings.TrimSpace(s) {
				case "code":
					req.Surfaces.Code = true
				case "database":
					req.Surfaces.Database = true
				case "api":
					req.Surfaces.API = true
				default:
					return usage()
				}
			}
		}
		return call(http.MethodPost, "", req)
	case verb == "changes" && len(rest) > 1:
		changes := []shadow.Change{}
		for _, f := range rest[1:] {
			sql, err := os.ReadFile(f)
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return 2
			}
			changes = append(changes, shadow.Change{Name: filepath.Base(f), SQL: string(sql)})
		}
		return one(http.MethodPut, "/changes", map[string]any{"changes": changes})
	case verb == "evidence" && len(rest) == 2:
		req := map[string]any{}
		if !file(rest[1], "bundle", req) {
			return 2
		}
		return one(http.MethodPost, "/evidence", req["bundle"])
	case (verb == "traffic" || verb == "rules") && *app != "" && len(rest) == 0:
		return api(http.MethodGet, "/"+verb+"?app="+url.QueryEscape(*app), nil)
	case verb == "disengage" && *reason != "" && len(rest) == 0:
		req := map[string]any{"reason_code": *reason}
		for k, v := range map[string]string{"app": *app, "session_id": *session, "run_id": *run, "note": *note} {
			if v != "" {
				req[k] = v
			}
		}
		if !file(*repro, "repro_payload", req) {
			return 2
		}
		return api(http.MethodPost, "/disengagements", req)
	case verb == "rule" && *kind != "" && len(rest) == 1:
		req := map[string]any{"kind": *kind}
		if *mode != "" {
			req["mode"] = *mode
		}
		if !file(*spec, *kind, req) {
			return 2
		}
		return api(http.MethodPost, "/disengagements/"+url.PathEscape(rest[0])+"/rule", req)
	case verb == "rule-summary" && *app != "" && len(rest) == 0:
		return api(http.MethodGet, "/rules/summary?app="+url.QueryEscape(*app), nil)
	case verb == "rule-mode" && *mode != "" && len(rest) == 1:
		return api(http.MethodPost, "/rules/"+url.PathEscape(rest[0])+"/mode", map[string]any{"mode": *mode})
	case verb == "catches" && len(rest) == 1:
		return api(http.MethodGet, "/rules/"+url.PathEscape(rest[0])+"/catches", nil)
	case verb == "false-reject" && *catch != "" && len(rest) == 1:
		return api(http.MethodPost, "/rules/"+url.PathEscape(rest[0])+"/false-rejects", map[string]any{"catch_id": *catch})
	case verb == "retire-rule" && len(rest) == 1:
		return api(http.MethodDelete, "/rules/"+url.PathEscape(rest[0]), nil)
	case verb == "refresh-template" && *app != "" && len(rest) == 0:
		return refreshTemplate(*configFile, *app, stdout, stderr)
	case verb == "status" && len(rest) == 0:
		return call(http.MethodGet, "", nil)
	case verb == "check-receipt" && *pubKey != "" && len(rest) == 1:
		return checkShadowReceipt(*pubKey, rest[0], *allowPartial, stdout, stderr)
	case len(rest) != 1 || *witness != "" && verb != "promote":
		return usage()
	case verb == "status":
		return one(http.MethodGet, "", nil)
	case verb == "verify" || verb == "promote" || verb == "settle" || verb == "replay":
		return one(http.MethodPost, "/"+verb, nil)
	case verb == "discard":
		return one(http.MethodDelete, "", nil)
	}
	return usage()
}

// refreshTemplate runs where the operator is: no caller of the server can start
// a dump of production.
func refreshTemplate(path, name string, stdout, stderr io.Writer) int {
	fail := func(err error) int { fmt.Fprintf(stderr, "error: %v\n", err); return 1 }
	if err := loadDefaultEnv(); err != nil {
		return fail(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		return fail(err)
	}
	app, ok := config.ShadowApp{}, false
	if cfg.Shadow != nil {
		app, ok = cfg.Shadow.Apps[name]
	}
	if !ok {
		return fail(fmt.Errorf("%s has no shadow app %s", path, name))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	generation, err := shadow.RefreshTemplate(ctx, app.Database)
	if err != nil {
		return fail(err)
	}
	fmt.Fprintf(stdout, "Template %s is ready (generation %s). New copies are made of it.\n", app.Database.Branch.Template, generation)
	return 0
}

func shadowCall(u, method string, body any, stdout, stderr io.Writer, headers ...string) int {
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, u, rd)
	if err != nil {
		fmt.Fprintln(stderr, "error: invalid server URL")
		return 2
	}
	if tok := os.Getenv("SEIGO_TOKEN"); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	client := &http.Client{Timeout: 90 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, bytes.TrimSpace(raw), "", "  ") != nil {
		pretty.Write(raw)
	}
	fmt.Fprintln(stdout, pretty.String())
	if resp.StatusCode/100 != 2 {
		fmt.Fprintf(stderr, "refused: %s\n", resp.Status)
		return 1
	}
	return 0
}

// checkShadowReceipt verifies a receipt offline with a key the user trusts. It
// accepts a bare receipt or the session JSON that promote prints. A session must
// be the one the receipt is about, with the witness the receipt names.
func checkShadowReceipt(keyFile, file string, allowPartial bool, stdout, stderr io.Writer) int {
	fail := func(err error) int { fmt.Fprintf(stderr, "INVALID: %v\n", err); return 1 }
	pem, err := os.ReadFile(keyFile)
	if err != nil {
		return fail(err)
	}
	pub, err := proof.ParsePublicKeyPEM(string(pem))
	if err != nil {
		return fail(err)
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return fail(err)
	}
	var kind struct {
		Schema string `json:"schema"` // only a bare receipt has one
	}
	if err := json.Unmarshal(raw, &kind); err != nil {
		return fail(err)
	}
	r := &shadow.Receipt{}
	if kind.Schema != "" {
		if err := json.Unmarshal(raw, r); err != nil {
			return fail(err)
		}
	} else {
		sess := &shadow.Session{}
		if err := json.Unmarshal(raw, sess); err != nil {
			return fail(err)
		}
		if err := sess.CheckReceipt(pub); err != nil {
			return fail(err)
		}
		r = sess.Receipt
	}
	if err := r.Verify(pub); err != nil {
		return fail(err)
	}
	if !r.Complete && !allowPartial {
		return fail(errors.New("the signature is good, but the promotion is partial: an API call failed (--allow-partial accepts this)"))
	}
	fmt.Fprintf(stdout, "VALID receipt for session %s (app %s), promoted by %s, complete=%v\n", r.SessionID, r.App, r.Steward, r.Complete)
	return 0
}
