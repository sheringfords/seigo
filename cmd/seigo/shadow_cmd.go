package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/shadow"
)

const shadowUsage = `usage:
  seigo shadow create --app <app> [--surfaces code,database,api] [--scope repo:<app>/path ...]
  seigo shadow changes <session> <file.sql>...      (sessions without migration files)
  seigo shadow verify <session>                     (operators only, when the app has a verify command)
  seigo shadow promote <session>                    (stewards only)
  seigo shadow status [<session>]
  seigo shadow discard <session>
  seigo shadow check-receipt --public-key <signing.pub> [--allow-partial] <session-or-receipt.json>

The server is --server or SEIGO_SERVER (default http://127.0.0.1:7700).
The bearer token is read from SEIGO_TOKEN.`

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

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
	def := os.Getenv("SEIGO_SERVER")
	if def == "" {
		def = "http://127.0.0.1:7700"
	}
	base := fs.String("server", def, "Seigo server URL (or set SEIGO_SERVER)")
	app := fs.String("app", "", "shadow app name (create)")
	surfaces := fs.String("surfaces", "", "comma-separated subset of code,database,api (create; default all configured)")
	pubKey := fs.String("public-key", "", "trusted Seigo public key PEM (check-receipt)")
	allowPartial := fs.Bool("allow-partial", false, "accept the receipt of a promotion in which an API call failed (check-receipt)")
	var scopes listFlag
	fs.Var(&scopes, "scope", "write scope, repeatable (create)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	rest := fs.Args()
	call := func(method, path string, body any) int {
		return shadowCall(strings.TrimRight(*base, "/")+"/v1/shadow/sessions"+path, method, body, stdout, stderr)
	}
	one := func(method, suffix string, body any) int {
		return call(method, "/"+url.PathEscape(rest[0])+suffix, body)
	}
	switch {
	case verb == "create" && *app != "" && len(rest) == 0:
		req := shadow.CreateRequest{App: *app, WriteScopes: scopes}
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
	case verb == "status" && len(rest) == 0:
		return call(http.MethodGet, "", nil)
	case verb == "check-receipt" && *pubKey != "" && len(rest) == 1:
		return checkShadowReceipt(*pubKey, rest[0], *allowPartial, stdout, stderr)
	case len(rest) != 1:
		return usage()
	case verb == "status":
		return one(http.MethodGet, "", nil)
	case verb == "verify" || verb == "promote":
		return one(http.MethodPost, "/"+verb, nil)
	case verb == "discard":
		return one(http.MethodDelete, "", nil)
	}
	return usage()
}

func shadowCall(u, method string, body any, stdout, stderr io.Writer) int {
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
