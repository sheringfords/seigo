package config

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"
)

const (
	maxCallbackAllowlist = 64
	// MaxCallbackURL is how many bytes the URL of a callback has at most.
	MaxCallbackURL = 2048
)

// ErrCallbackURL means that callbacks do not go to a URL. The error never repeats it:
// a path can have a secret.
var ErrCallbackURL = errors.New("invalid callback URL")

// callbackTarget is a URL in the one form in which it is compared.
type callbackTarget struct {
	host, path string // host with its port
	query      bool
}

func parseCallbackURL(raw string) (callbackTarget, error) {
	bad := func(why string) (callbackTarget, error) {
		return callbackTarget{}, fmt.Errorf("%w: %s", ErrCallbackURL, why)
	}
	if raw == "" || len(raw) > MaxCallbackURL {
		return bad(fmt.Sprintf("it must have 1 to %d bytes", MaxCallbackURL))
	}
	for _, c := range []byte(raw) {
		if c <= ' ' || c >= 0x7f || c == '\\' {
			return bad("it must be plain ASCII without spaces and backslashes")
		}
	}
	u, err := url.Parse(raw)
	switch {
	case err != nil || u.Scheme != "https" || u.Opaque != "" || u.Hostname() == "":
		return bad("it must begin with https:// and a host")
	case strings.Contains(u.Host, "*"):
		return bad("its host must not have a wildcard")
	case u.User != nil:
		return bad("it must not have a user or a password")
	case strings.Contains(raw, "#"):
		return bad("it must not have a fragment")
	}
	p := u.EscapedPath()
	clean := path.Clean(p)
	if strings.HasSuffix(p, "/") && clean != "/" {
		clean += "/"
	}
	// An encoded dot or slash can mean another path at the receiver than here.
	lower := strings.ToLower(p)
	if p == "" || p != clean || strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
		return bad("its path must begin with a slash and have no empty, dot or encoded-slash segments")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return callbackTarget{host: strings.ToLower(u.Hostname()) + "|" + port, path: p, query: u.RawQuery != "" || u.ForceQuery}, nil
}

func (c *Config) validateCallbacks() error {
	if n := len(c.CallbackAllowlist); n > maxCallbackAllowlist {
		return fmt.Errorf("callback_allowlist has %d entries, and the limit is %d", n, maxCallbackAllowlist)
	}
	var errs []error
	for i, entry := range c.CallbackAllowlist {
		t, err := parseCallbackURL(entry)
		if err == nil && t.query {
			err = fmt.Errorf("%w: it must not have a query", ErrCallbackURL)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("callback_allowlist: entry %d: %w", i+1, err))
		}
	}
	return errors.Join(errs...)
}

// AllowsCallback returns nil if callbacks may go to raw. An entry of the list that
// ends with a slash allows everything below it, with or without a query. Any other
// allows that URL only. Without a list nothing is allowed.
func (c *Config) AllowsCallback(raw string) error {
	if len(c.CallbackAllowlist) == 0 {
		return fmt.Errorf("%w: callback_allowlist is not configured", ErrCallbackURL)
	}
	t, err := parseCallbackURL(raw)
	if err != nil {
		return err
	}
	for _, entry := range c.CallbackAllowlist {
		e, err := parseCallbackURL(entry)
		if err != nil || e.host != t.host {
			continue
		}
		if e.path == t.path && !t.query || strings.HasSuffix(e.path, "/") && strings.HasPrefix(t.path, e.path) {
			return nil
		}
	}
	return fmt.Errorf("%w: it is not in callback_allowlist", ErrCallbackURL)
}
