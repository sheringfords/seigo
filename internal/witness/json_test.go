package witness

import (
	"encoding/json"
	"math/rand"
	"regexp"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/protocol"
)

// The parser is hand-written, so it is held against two others: it accepts
// nothing that encoding/json does not, refuses valid JSON only for the reasons
// of the profile, and agrees with the JCS code that the rest of Seigo uses.
func TestParserAgainstEncodingJSON(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	pieces := []string{"{", "}", "[", "]", ",", ":", `"a"`, `"b"`, `"A"`, `"a"`, `"😀"`, `"\ud800"`, `"é"`, "0", "-1", "12", "1.5", "-0", "01", "1e2", "true", "false", "null", " ", "\n", `"`, `\`, "x", "\x00", "\xff"}
	accepted := 0
	check := func(in []byte) {
		v, err := parse(in)
		if err == nil {
			accepted++
			if !json.Valid(in) {
				t.Fatalf("accepted %q", in)
			}
			got, err := canonical(v)
			if err != nil {
				t.Fatalf("%q: %v", in, err)
			}
			if want, err := protocol.JCS(in); err == nil && string(got) != string(want) {
				t.Fatalf("%q: %s, JCS says %s", in, got, want)
			}
			if again, err := parse(got); err != nil {
				t.Fatalf("%s: %v", got, err)
			} else if twice, _ := canonical(again); string(twice) != string(got) {
				t.Fatalf("%s becomes %s", got, twice)
			}
		} else if code(err) == "malformed_json" && json.Valid(in) {
			t.Fatalf("refused %q: %v", in, err)
		}
	}
	for range 200000 {
		var in []byte
		for range 1 + rng.Intn(9) {
			in = append(in, pieces[rng.Intn(len(pieces))]...)
		}
		check(in)
	}
	good := string(issue(t, testDraft(Confirmed, "dispatched", "target_reported")))
	for range 20000 {
		in := []byte(good)
		for range 1 + rng.Intn(3) {
			in[rng.Intn(len(in))] = pieces[rng.Intn(len(pieces))][0]
		}
		check(in)
	}
	if accepted < 5000 {
		t.Errorf("only %d inputs were accepted", accepted)
	}
}

// Whatever cannot be signed exactly is an error, never a repaired value.
func TestIssueFailsClosed(t *testing.T) {
	for name, detail := range map[string]any{
		"float": 1.5, "whole float": 2.0, "beyond 2^53": int64(1) << 53, "bytes": "\xff", "struct": struct{ A int }{1}, "number": json.Number("1"),
	} {
		d := testDraft(Confirmed, "target_reported")
		d.Events[0].Detail = map[string]any{"x": detail}
		if out, err := Issue(testKey(1), d); err == nil {
			t.Errorf("%s was signed: %s", name, out)
		}
	}
	d := testDraft(Confirmed, "dispatched")
	if _, err := Issue(testKey(1), d); code(err) != "finality" {
		t.Errorf("signed a success that nothing supports: %v", err)
	}
	d = testDraft(Confirmed, "target_reported")
	d.NotClaimed = nil
	if _, err := Issue(testKey(1), d); code(err) != "claim_boundary" {
		t.Errorf("signed without a boundary: %v", err)
	}
	if _, err := InToto(testKey(2), issue(t, testDraft(Confirmed, "target_reported"))); err == nil {
		t.Error("wrapped somebody else's witness")
	}
}

// The error codes of the specification, of this package and of the vectors.
func TestEveryCodeHasAVector(t *testing.T) {
	seen := map[string]bool{"too_large": true, "bad_pin": true} // by size, and a usage error
	f := buildVectors(t)
	for _, c := range f.Canonical {
		seen[c.Error] = true
	}
	for _, c := range f.Witnesses {
		seen[c.Error] = true
	}
	for _, file := range []string{"../canonjson/profile.go", "witness.go", "object.go", "../../tools/execution-witness-verify.mjs", "../../docs/witness-v1.md"} {
		re := regexp.MustCompile(`fail\("([a-z_0-9]+)"`)
		if file[len(file)-2:] == "md" {
			re = regexp.MustCompile("(?m)^\\| `([a-z_0-9]+)` \\| [A-Z]")
		}
		n := 0
		_, text, found := strings.Cut(read(t, file), "## Error codes")
		if !found {
			text = read(t, file)
		}
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			n++
			if c := m[1]; !seen[c] && c != "usage" {
				t.Errorf("%s: code %s has no vector", file, c)
			}
		}
		if n < 5 && file != "object.go" {
			t.Errorf("%s: found %d codes", file, n)
		}
	}
}
