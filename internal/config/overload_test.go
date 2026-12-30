package config

import (
	"testing"
	"time"
)

func TestOverloadLimits(t *testing.T) {
	target := map[string]TargetConfig{"target": {BaseURL: "http://localhost:1"}}
	for _, c := range []struct {
		name string
		in   *OverloadConfig
		want Overload
		bad  bool
	}{
		{"nothing", nil, DefaultOverload, false},
		{"one value", &OverloadConfig{DataSlots: 100}, Overload{100, 8, 32, 8, 256, 2 * time.Second, 64 << 20, 8 << 20}, false},
		{"all", &OverloadConfig{1, 2, 3, 4, 9, "5s", 60, 7}, Overload{1, 2, 3, 4, 9, 5 * time.Second, 60, 7}, false},
		{"small total", &OverloadConfig{BodyBytes: 1 << 20}, Overload{32, 8, 32, 8, 256, 2 * time.Second, 1 << 20, 1 << 20}, false},
		{"negative slots", &OverloadConfig{ControlSlots: -1}, DefaultOverload, true},
		{"no wait", &OverloadConfig{QueueWait: "0s"}, DefaultOverload, true},
		{"not a time", &OverloadConfig{QueueWait: "soon"}, DefaultOverload, true},
		{"negative bytes", &OverloadConfig{BodyBytes: -1}, DefaultOverload, true},
		{"caller over total", &OverloadConfig{BodyBytes: 5, BodyBytesPerCaller: 6}, DefaultOverload, true},
	} {
		cfg := &Config{Version: 1, Targets: target, Overload: c.in}
		got, err := cfg.Limits()
		if got != c.want || (err != nil) != c.bad || (cfg.Validate() != nil) != c.bad {
			t.Errorf("%s: %+v %v", c.name, got, err)
		}
	}
}

func TestKeepAliveReads(t *testing.T) {
	for entry, ok := range map[string]bool{
		"GET /items": true, "HEAD /": true, "get /items": true, "POST /query": true, "POST /query/deep": true,
		"POST /items": false, "DELETE /items": false, "OPTIONS /items": false, "/items": false, "GET": false, "GET items": false, "GET /a/../b": false, "GET /a*": false, "GET /a?x=1": false,
	} {
		cfg := &Config{Version: 1, Targets: map[string]TargetConfig{"target": {BaseURL: "http://localhost:1",
			Effect: "read_only", ReadOnlyRoutes: []string{"POST /query"}, KeepAliveReads: []string{entry}}}}
		if err := cfg.Validate(); (err == nil) != ok {
			t.Errorf("%q: %v", entry, err)
		}
	}
	target := TargetConfig{KeepAliveReads: []string{"GET /items", "POST /items"}} // the second without Validate
	for _, c := range []struct {
		method, path string
		want         bool
	}{{"GET", "/items", true}, {"GET", "/items/1", true}, {"GET", "/itemsX", false}, {"GET", "/", false}, {"HEAD", "/items", false}, {"POST", "/items", false}} {
		if got := target.ReusesConnection(c.method, c.path); got != c.want {
			t.Errorf("%s %s = %v", c.method, c.path, got)
		}
	}
	if (TargetConfig{}).ReusesConnection("GET", "/items") {
		t.Error("a GET alone reuses a connection")
	}
}

// The pools follow the slots of the server, so that a full server has a connection for
// each of its calls.
func TestConnectionsFollowTheSlots(t *testing.T) {
	c := &Config{}
	o, err := c.Limits()
	if err != nil {
		t.Fatal(err)
	}
	if agents, operators := o.Connections(); agents != o.Data+4 || operators != o.Control+4 || o.Data == 0 || o.Control == 0 {
		t.Errorf("%d and %d connections for %+v", agents, operators, o)
	}
	if agents, operators := (Overload{Data: 200, Control: 3}).Connections(); agents != 204 || operators != 7 {
		t.Errorf("%d and %d", agents, operators)
	}
}
