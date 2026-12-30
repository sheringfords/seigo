package server

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/sheringfords/seigo/internal/config"
)

// The remote worker profile is a set of settings under which agents may work
// unattended against a server that others can reach. See
// docs/remote-worker-profile.md. The server answers from its own running
// state, because flags are visible nowhere else.

// ProfileCheck is one requirement of the profile.
type ProfileCheck struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

func (s *Server) handleRemoteProfile(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireRole(w, r, RoleOperator); !ok {
		return
	}
	checks := s.remoteProfile(r.Context())
	ok := !slices.ContainsFunc(checks, func(c ProfileCheck) bool { return !c.OK })
	writeJSON(w, http.StatusOK, map[string]any{"ok": ok, "checks": checks})
}

func (s *Server) remoteProfile(ctx context.Context) []ProfileCheck {
	var out []ProfileCheck
	add := func(name string, ok bool, good, bad string) {
		if !ok {
			good = bad
		}
		out = append(out, ProfileCheck{name, ok, good})
	}
	add("authentication", s.authEnabled(), "every request is authenticated", "no tokens and no mTLS: everybody who reaches the server is an operator")
	add("shell actions", !s.allowShell, "off", "--allow-shell-actions is on: HTTP callers can run commands on this host")
	add("local verification", !s.allowShadowVerify, "off", "--allow-local-shadow-verify is on: code written by agents can run on this host")
	out = append(out, ConfigProfile(s.cfg)...)
	if s.cfg.Shadow == nil {
		return out
	}
	operators := map[string]bool{}
	for _, name := range s.auth.OperatorTokens {
		operators[name] = true
	}
	maps.Copy(operators, s.auth.MTLSOperators)
	for _, name := range slices.Sorted(maps.Keys(s.cfg.Shadow.Apps)) {
		app := s.cfg.Shadow.Apps[name]
		add("app "+name+": a steward can sign in", slices.ContainsFunc(app.Stewards, func(p string) bool { return p != "" && operators[p] }),
			"yes", "none of its stewards is an operator of this server, so nobody can promote")
		if app.VerifierURL != "" && s.shadow != nil {
			inc, _, err := s.shadowWorker(ctx, app.VerifierWorkerID)
			add("app "+name+": verifier enrolled", err == nil, fmt.Sprintf("%s, incarnation %d", app.VerifierWorkerID, inc), fmt.Sprint(err))
		}
	}
	return out
}

// ConfigProfile checks what seigo.yaml alone decides.
func ConfigProfile(cfg *config.Config) []ProfileCheck {
	if cfg.Shadow == nil || len(cfg.Shadow.Apps) == 0 {
		return []ProfileCheck{{"shadow apps", false, "none is configured, so agents write to production directly"}}
	}
	var out []ProfileCheck
	for _, name := range slices.Sorted(maps.Keys(cfg.Shadow.Apps)) {
		app := cfg.Shadow.Apps[name]
		blank := len(app.Stewards) == 0 || slices.ContainsFunc(app.Stewards, func(p string) bool { return strings.TrimSpace(p) == "" })
		c := ProfileCheck{"app " + name + ": stewards", !blank, strings.Join(app.Stewards, ", ")}
		if blank {
			c.Detail = "stewards is empty or has an empty name"
		}
		out = append(out, c)
		c = ProfileCheck{"app " + name + ": external verifier", true, "not needed: the app runs no code to verify"}
		if app.Executes() {
			c.OK, c.Detail = app.VerifierURL != "", app.VerifierURL
			if !c.OK {
				c.Detail = "verifier_url is not set, so it can only be verified by running agents' code on this host"
			}
		}
		out = append(out, c)
		for _, a := range app.API {
			c = ProfileCheck{"app " + name + ": target " + a.Target + " is exclusive", cfg.Shadow.ExclusiveTarget(a.Target), "writes only through a promotion"}
			if !c.OK {
				c.Detail = "exclusive: true is missing, so agents can write to it without a shadow session"
			}
			out = append(out, c)
		}
	}
	return out
}
