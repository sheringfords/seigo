package reconcile

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/canonjson"
)

// A pointer that resolves can be built again from its tokens, and leads to the
// same place.
func FuzzJSONPointer(f *testing.F) {
	for _, at := range []string{"", "/", "/a/0", "/a~1b", "/m~0n", "/~01", "/a/-", "a", "/~", "/~2", "/a/01"} {
		f.Add(at, `{"a":[1,{"b":null}],"":0,"a/b":1,"m~n":8,"~1":9}`)
	}
	f.Fuzz(func(t *testing.T, at, text string) {
		doc, err := canonjson.ParseStrict([]byte(text))
		if err != nil {
			return
		}
		v, ok := resolvePointer(doc, at)
		tokens, err := parsePointer(at)
		if err != nil {
			if ok {
				t.Fatalf("%q resolves, and is no pointer", at)
			}
			return
		}
		again := ""
		for _, token := range tokens {
			again += "/" + strings.ReplaceAll(strings.ReplaceAll(token, "~", "~0"), "/", "~1")
		}
		if again != at {
			t.Fatalf("%q was read as %q", at, again)
		}
		if ok && at == "" {
			a, _ := json.Marshal(v)
			b, _ := json.Marshal(doc)
			if string(a) != string(b) {
				t.Fatal("the empty pointer is not the whole document")
			}
		}
	})
}

// However a Link header is written, one more link to a next page is seen, and a
// header that is not readable is never taken for "no more pages".
func FuzzLinkHeader(f *testing.F) {
	for _, s := range []string{`<a>; rel="next"`, `<a>; rel=prev`, `<a>; title="x, y"; rel="last next"`, `<a`, `<a>; rel="`, `,,`, `<a>;;`, `<a>; x="\"`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := linkHasNext([]string{s})
		if linkHasNext([]string{s, `<n>; rel="next"`}) != yes || linkHasNext([]string{`<n>; rel="next"`, s}) != yes {
			t.Fatalf("%q hides the next page", s)
		}
		if got != unknown && linkHasNext([]string{s + `, <n>; rel="next"`}) != yes {
			t.Fatalf("%q hides the next page behind it", s)
		}
		if got == no && linkHasNext([]string{s, "<"}) != unknown {
			t.Fatalf("%q makes a broken header readable", s)
		}
	})
}

// No answer without the token settles a run as present, and none with a sign of
// more pages, another status or a cut settles it at all.
func FuzzProbePackEvaluate(f *testing.F) {
	const token = "k-1"
	floor := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	for _, body := range []string{
		`{"object":"list","data":[],"page":{"has_more":false}}`,
		`{"object":"list","data":[{"metadata":{"reference":"k-1"},"created":1798545600,"status":"succeeded"}],"page":{"has_more":false}}`,
		`{"object":"list","data":[{"metadata":{"reference":"k-10"},"created":1798545600,"status":"succeeded"}],"page":{"has_more":true}}`,
		`{"key":"k-1","at":1798545600000,"state":{"code":2}}`, `{"key":"k-1","state":{"code":0},"final":true}`, `[]`, `{}`, ``, `null`,
	} {
		f.Add(body, "", 200)
	}
	f.Add(`[]`, `<x>; rel="next"`, 200)
	f.Add(`[]`, ``, 404)
	packs := []*ProbePack{pack(f, listPack), pack(f, arrayPack), pack(f, recordPack), pack(f, headPack)}
	f.Fuzz(func(t *testing.T, body, link string, status int) {
		header := http.Header{}
		if link != "" {
			header.Set("Link", link)
		}
		for _, p := range packs {
			got, why := p.evaluate(packAnswer{status: status, header: header, body: []byte(body)}, token, floor)
			if cut, _ := p.evaluate(packAnswer{status: status, header: header, body: []byte(body), cut: true}, token, floor); cut != VerdictInconclusive {
				t.Fatalf("%s: settled by a part of an answer", p.Name)
			}
			if got == VerdictInconclusive {
				continue
			}
			if status != 200 || linkHasNext(header.Values("Link")) != no {
				t.Fatalf("%s: %s (%s) from HTTP %d, Link %q", p.Name, got, why, status, link)
			}
			doc, err := canonjson.ParseStrict([]byte(body))
			if err != nil {
				t.Fatalf("%s: %s from an answer that is not JSON", p.Name, got)
			}
			if top, ok := doc.(map[string]any); ok && top["has_more"] == true {
				t.Fatalf("%s: %s with more pages", p.Name, got)
			}
			if raw, _ := canonjson.JCSValue(doc); got == VerdictConfirmedCommitted && !strings.Contains(string(raw), `"`+token+`"`) {
				t.Fatalf("%s: present without the token: %s", p.Name, raw)
			}
			// The same answer never settles another run as present.
			if other, _ := p.evaluate(packAnswer{status: status, header: header, body: []byte(body)}, "k-other-run-7f", floor); got == VerdictConfirmedCommitted && other != VerdictInconclusive && !strings.Contains(body, "k-other") {
				t.Fatalf("%s: %s for a run that the answer does not name", p.Name, other)
			}
		}
	})
}

// The validator ends for every file, and the gate can render what it accepts.
func FuzzValidateProbePack(f *testing.F) {
	for _, text := range goodPacks {
		f.Add(text)
	}
	f.Add("a: &a [*a]")
	f.Add("absent_when: [{in: [{a: 1}]}]\npresent_when: [{in: [{a: 1}]}]")
	f.Fuzz(func(t *testing.T, text string) {
		p, err := ParseProbePack([]byte(text))
		if err != nil || ValidateProbePack(p) != nil {
			return
		}
		if p.Request.Method != "GET" && p.Request.Method != "HEAD" {
			t.Fatal("a pack that writes")
		}
		req := ProbeRequest{RunID: "run-1", IdempotencyKey: "key-1"}
		target, token, err := p.url(req)
		if err != nil || !strings.HasPrefix(target, p.Request.Origin+"/") || !strings.Contains(token, "run-1") && !strings.Contains(token, "key-1") {
			t.Fatalf("%q asks for %q with token %q: %v", text, target, token, err)
		}
		now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
		_, _ = gateCases(p, token, now, now)
	})
}
