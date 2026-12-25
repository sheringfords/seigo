package shadow

import (
	"encoding/json"
	"errors"
	"testing"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// A value without a canonical form has no digest, so nothing can be signed
// about it, and it matches nothing.
func TestDigestHasNoFallback(t *testing.T) {
	for name, v := range map[string]any{
		"invalid UTF-8":          []string{"a\xffb"},
		"invalid UTF-8 deep":     []Change{{Name: "1.sql", SQL: "SELECT '\xe9'"}},
		"invalid UTF-8 in a key": map[string]string{"\xff": "x"},
		"invalid raw JSON":       Expect{Body: json.RawMessage("\"\xff\"")},
		"keys differ in case":    map[string]string{"api:Pay": "1", "api:pay": "2"},
		"integer beyond doubles": map[string]any{"n": json.Number("9007199254740993")},
		"lone surrogate":         json.RawMessage(`"\ud800"`),
	} {
		d, err := digest("x", v)
		if !errors.Is(err, errNoDigest) || !errors.Is(err, ErrInvalid) || d != "" {
			t.Errorf("%s: digest %q, error %v", name, d, err)
		}
		if matches(d, "x", v) {
			t.Errorf("%s matches the empty digest", name)
		}
		if sig, err := signWith(nil, d, err); err == nil || sig != "" {
			t.Errorf("%s was signed", name)
		}
	}
	if sig, err := signWith(nil, "", nil); err == nil || sig != "" {
		t.Error("the empty digest was signed")
	}
	w := Witness{Schema: witnessSchema, App: "a\xff"}
	if err := w.Verify(make([]byte, 32)); err == nil {
		t.Error("a witness without a digest verified")
	}
}

// Real databases and answers hold what RFC 8785 has no form for. They are
// covered in another, unambiguous way instead of not at all.
func TestDigestsOfRealData(t *testing.T) {
	a := dbState{Tables: map[string]tableState{"users": {Rows: 1}, "Users": {Rows: 2}}}
	b := dbState{Tables: map[string]tableState{"users": {Rows: 2}, "Users": {Rows: 1}}}
	if must(a.digest()) == must(b.digest()) {
		t.Error("two databases have one digest")
	}
	job := func(body string) replayJob {
		return replayJob{Items: []TrafficItem{{Exchange: Exchange{Expect: Expect{Body: json.RawMessage(body)}}}}}
	}
	seen := map[string]string{}
	for _, body := range []string{`{"id":9007199254740993}`, `{"id":9007199254740992}`, `{"id":1,"ID":2}`, `{"id":1}`, `"<"`,
		`{"$text":"{\"id\":9007199254740993}"}`, `{"$text":"x"}`} {
		d := must(job(body).corpus())
		if old, dup := seen[d]; dup {
			t.Errorf("%s and %s have one digest", old, body)
		}
		seen[d] = body
		// The verifier sees the job after a trip through JSON.
		var there replayJob
		if err := json.Unmarshal(must(json.Marshal(job(body))), &there); err != nil {
			t.Fatal(err)
		}
		if must(there.corpus()) != d || must(workOrder{Replay: &there}.digest()) != must(workOrder{Replay: ptr(job(body))}.digest()) {
			t.Errorf("%s has another digest at the verifier", body)
		}
	}
	// A body with a canonical form is covered by that form.
	if must(job(`{"b":1.0,"a":2}`).corpus()) != must(job(`{"a":2,"b":1}`).corpus()) {
		t.Error("two spellings of one answer have different digests")
	}
}

func ptr[T any](v T) *T { return &v }

// A cut in the middle of a character must not make a verdict unsignable.
func TestTailIsText(t *testing.T) {
	out := &tail{}
	_, _ = out.Write([]byte("\xa9 ok"))
	if _, err := digest("x", out.text()); err != nil || out.text() != "\ufffd ok" {
		t.Errorf("%q %v", out.text(), err)
	}
}
