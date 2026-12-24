package evidence

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"
)

func bundle() Bundle {
	return Bundle{Name: "fuzz", App: "billing", SessionID: "s1", Subject: strings.Repeat("a", 64), Kind: "fuzz", Engine: "go", Verdict: Pass, Cases: 10,
		ReportSHA256: strings.Repeat("b", 64), StartedAt: "2026-01-02T03:04:05Z", FinishedAt: "2026-01-02T03:05:05Z"}
}

func TestBundleIsBoundToOneCandidate(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	now := time.Date(2026, 1, 2, 4, 0, 0, 0, time.UTC)
	req := Requirement{Name: "fuzz", Key: pub, MinCases: 10, MaxAge: time.Hour}
	sub := Subject{"billing", "s1", strings.Repeat("a", 64)}

	b := bundle()
	if err := b.Sign(key); err != nil {
		t.Fatal(err)
	}
	if err := req.Verify(b, sub, now); err != nil {
		t.Fatal(err)
	}
	if err := req.Satisfied(b, now); err != nil {
		t.Fatal(err)
	}
	// Any change after signing.
	for name, change := range map[string]func(*Bundle){
		"cases": func(b *Bundle) { b.Cases++ }, "engine": func(b *Bundle) { b.Engine = "x" }, "report": func(b *Bundle) { b.ReportSHA256 = strings.Repeat("c", 64) },
		"finished": func(b *Bundle) { b.FinishedAt = "2026-01-02T03:06:05Z" }, "signature": func(b *Bundle) { b.Signature = "" },
	} {
		x := b
		if change(&x); req.Verify(x, sub, now) == nil {
			t.Errorf("accepted a changed %s", name)
		}
	}
	// Signed, but by somebody else or about something else.
	foreign := bundle()
	if err := foreign.Sign(other); err != nil {
		t.Fatal(err)
	}
	if req.Verify(foreign, sub, now) == nil {
		t.Error("accepted another key")
	}
	for name, change := range map[string]func(*Bundle){
		"name": func(b *Bundle) { b.Name = "static" }, "app": func(b *Bundle) { b.App = "crm" }, "session": func(b *Bundle) { b.SessionID = "s2" },
		"witness": func(b *Bundle) { b.Subject = strings.Repeat("d", 64) }, "future": func(b *Bundle) { b.FinishedAt = "2026-01-02T05:00:00Z" },
	} {
		x := bundle()
		change(&x)
		if err := x.Sign(key); err != nil {
			t.Fatal(err)
		}
		if req.Verify(x, sub, now) == nil {
			t.Errorf("accepted another %s", name)
		}
	}
	// Authentic, and not enough.
	if req.Satisfied(b, now.Add(time.Hour)) == nil {
		t.Error("an old bundle is enough")
	}
	few := bundle()
	few.Cases = 9
	if req.Satisfied(few, now) == nil {
		t.Error("9 of 10 cases are enough")
	}
	failed := bundle()
	failed.Verdict, failed.Failures = Fail, 1
	if err := failed.Sign(key); err != nil {
		t.Fatal(err)
	}
	if req.Verify(failed, sub, now) != nil || req.Satisfied(failed, now) == nil {
		t.Error("a failed run must be authentic and not enough")
	}
}

func TestBundleCannotContradictItself(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	for name, change := range map[string]func(*Bundle){
		"pass with failures": func(b *Bundle) { b.Failures = 1 }, "pass without cases": func(b *Bundle) { b.Cases = 0 },
		"negative": func(b *Bundle) { b.Cases = -1 }, "no verdict": func(b *Bundle) { b.Verdict = "ok" }, "kind": func(b *Bundle) { b.Kind = "vibes" },
		"order": func(b *Bundle) { b.StartedAt = "2026-01-03T00:00:00Z" }, "no engine": func(b *Bundle) { b.Engine = "" }, "subject": func(b *Bundle) { b.Subject = "x" },
	} {
		b := bundle()
		if change(&b); b.Sign(key) == nil {
			t.Errorf("signed: %s", name)
		}
	}
}

func TestSummarize(t *testing.T) {
	for _, c := range []struct {
		name, format, failOn, report string
		cases, failures              int64
		bad                          bool
	}{
		{"junit", "junit", "", `<testsuites><testsuite tests="3" failures="1"><testcase name="a"/><testcase name="b"><failure>x</failure></testcase><testcase name="c"><skipped/></testcase></testsuite></testsuites>`, 2, 1, false},
		{"junit clean", "junit", "", `<testsuite tests="1" failures="0" errors="0"><testcase name="a"/></testsuite>`, 1, 0, false},
		{"junit suite error", "junit", "", `<testsuite errors="1"><testcase name="a"/></testsuite>`, 1, 1, false},
		{"junit error outside a case", "junit", "", `<testsuite><error>import</error><testcase name="a"/></testsuite>`, 1, 1, false},
		{"junit only skipped", "junit", "", `<testsuite><testcase name="a"><skipped/></testcase></testsuite>`, 0, 0, false},
		{"junit cut off", "junit", "", `<testsuite><testcase name="a"/>`, 0, 0, true},
		{"junit other xml", "junit", "", `<html/>`, 0, 0, true},
		{"sarif clean", "sarif", "error", `{"version":"2.1.0","runs":[{"tool":{"driver":{"rules":[{"id":"r1"},{"id":"r2"}]}},"results":[]}]}`, 2, 0, false},
		{"sarif warning", "sarif", "error", `{"version":"2.1.0","runs":[{"tool":{"driver":{"rules":[{"id":"r1"}]}},"results":[{"ruleId":"r1"}]}]}`, 1, 0, false},
		{"sarif warning fails", "sarif", "warning", `{"version":"2.1.0","runs":[{"tool":{"driver":{"rules":[{"id":"r1"}]}},"results":[{"ruleId":"r1"}]}]}`, 1, 1, false},
		{"sarif rule default", "sarif", "error", `{"version":"2.1.0","runs":[{"tool":{"driver":{"rules":[{"id":"r1","defaultConfiguration":{"level":"error"}}]}},"results":[{"ruleId":"r1"}]}]}`, 1, 1, false},
		{"sarif suppressed", "sarif", "error", `{"version":"2.1.0","runs":[{"tool":{"driver":{}},"results":[{"ruleId":"r1","level":"error","suppressions":[{"kind":"inSource"}]}]}]}`, 1, 0, false},
		{"sarif crashed", "sarif", "error", `{"version":"2.1.0","runs":[{"tool":{"driver":{}},"invocations":[{"executionSuccessful":false}],"results":[]}]}`, 1, 1, false},
		{"sarif no run", "sarif", "error", `{"version":"2.1.0","runs":[]}`, 0, 0, true},
		{"go", "go-test-json", "", `{"Action":"start","Package":"p"}
{"Action":"run","Package":"p","Test":"A"}
{"Action":"pass","Package":"p","Test":"A"}
{"Action":"fail","Package":"p","Test":"B"}
{"Action":"skip","Package":"p","Test":"C"}
{"Action":"fail","Package":"p"}`, 2, 1, false},
		{"go build failure", "go-test-json", "", `{"Action":"start","Package":"p"}
{"Action":"fail","Package":"p"}`, 0, 1, false},
		{"go cut off", "go-test-json", "", `{"Action":"start","Package":"p"}
{"Action":"pass","Package":"p","Test":"A"}`, 0, 0, true},
		{"unknown", "tap", "", ``, 0, 0, true},
	} {
		cases, failures, err := Summarize(c.format, []byte(c.report), c.failOn)
		if (err != nil) != c.bad || cases != c.cases || failures != c.failures {
			t.Errorf("%s: %d cases, %d failures, %v", c.name, cases, failures, err)
		}
	}
}
