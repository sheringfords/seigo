package config

import (
	"errors"
	"strings"
	"testing"
)

func TestAllowsCallback(t *testing.T) {
	c := &Config{CallbackAllowlist: []string{"https://hooks.example.com/seigo/", "https://one.example.com:8443/exact"}}
	if err := c.validateCallbacks(); err != nil {
		t.Fatal(err)
	}
	for _, good := range []string{
		"https://hooks.example.com/seigo/", "https://hooks.example.com/seigo/run/1", "https://HOOKS.example.com:443/seigo/a?token=x",
		"https://one.example.com:8443/exact",
	} {
		if err := c.AllowsCallback(good); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
	for _, bad := range []string{
		"", "http://hooks.example.com/seigo/a", "https://hooks.example.com/seigo", "https://hooks.example.com/seigox", "https://hooks.example.com/other",
		"https://hooks.example.com:444/seigo/a", "https://hooks.example.com.evil.com/seigo/a", "https://evil.com/https://hooks.example.com/seigo/",
		"https://hooks.example.com@evil.com/seigo/a", "https://u:p@hooks.example.com/seigo/a", "https://hooks.example.com/seigo/a#f", "https://hooks.example.com/seigo/a#",
		"https://hooks.example.com/seigo/../other", "https://hooks.example.com/seigo/%2e%2e/other", "https://hooks.example.com/seigo/..%2Fother",
		"https://hooks.example.com/seigo//a", "https://hooks.example.com/seigo/./a", `https://hooks.example.com/seigo/\..\a`, "https://hooks.example.com\\@evil.com/seigo/",
		"https://hooks.example.com/seigo/a b", "https://hooks.example.com/seigo/\n", "https://hooks.example.com/seigo/é", "//hooks.example.com/seigo/a", "https:hooks.example.com/seigo/a",
		"https://one.example.com:8443/exact/more", "https://one.example.com:8443/exact?q=1", "https://one.example.com:8443/exact?", "https://one.example.com/exact",
		"https://hooks.example.com/seigo/" + strings.Repeat("a", MaxCallbackURL),
	} {
		err := c.AllowsCallback(bad)
		if !errors.Is(err, ErrCallbackURL) {
			t.Errorf("%q: %v", bad, err)
		} else if len(bad) > 10 && strings.Contains(err.Error(), bad) {
			t.Errorf("the error repeats the URL: %v", err)
		}
	}
	if err := (&Config{}).AllowsCallback("https://hooks.example.com/seigo/a"); !errors.Is(err, ErrCallbackURL) {
		t.Errorf("without a list: %v", err)
	}
}

func TestCallbackAllowlistOfAFile(t *testing.T) {
	for _, head := range []string{
		"version: 1\ntargets: { aa: { base_url: http://127.0.0.1:1 } }\n",
		"version: 2\ntargets: { aa: { designate: { http: { url: http://127.0.0.1:1 } } } }\n",
	} {
		c, err := loadText(t, head+"callback_allowlist: [\"https://hooks.example.com/seigo/\"]\n")
		if err != nil || c.AllowsCallback("https://hooks.example.com/seigo/a") != nil {
			t.Errorf("%q: %+v %v", head, c, err)
		}
		for _, entry := range []string{"http://hooks.example.com/", "https://hooks.example.com", "https://*.example.com/a/", "https://h.example.com/a/?q=1", "https://u@h.example.com/", "https://h.example.com/a/../"} {
			if _, err := loadText(t, head+"callback_allowlist: [\""+entry+"\"]\n"); err == nil || !strings.Contains(err.Error(), "callback_allowlist: entry 1") {
				t.Errorf("%q %s: %v", head, entry, err)
			}
		}
	}
}
