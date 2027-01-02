package protocol

import (
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

// FuzzParseRequestHeaders: headers that are accepted say the same after they are
// written and read again, so that nothing is lost on the way through a second Seigo.
func FuzzParseRequestHeaders(f *testing.F) {
	names := []string{HeaderKey, HeaderIdempotencyKey, HeaderAgentID, HeaderParentRunID, HeaderTxID, HeaderSessionID, HeaderEpoch, HeaderBranchID,
		HeaderApprovalID, HeaderLease, HeaderResourceKey, HeaderExpectedVersion, HeaderLockTTLMs, HeaderTaintLabels, HeaderFenceToken, HeaderForkToken, HeaderProtocol}
	// One line for each header: the index of its name, a letter from a on, and a value.
	f.Add("ak1\nbk1\nca")
	f.Add("ak1\nbk2")
	f.Add("fs\ng3\nhmain")
	f.Add("g3")
	f.Add("l0\nm250\nnuntrusted")
	f.Add("m0")
	f.Add("m99999999999999999999")
	f.Add("oft1.YQ.1.2")
	f.Add("oacct:1:2")
	f.Add("aa\nab")
	f.Add("q1")
	f.Add("q9")
	f.Fuzz(func(t *testing.T, lines string) {
		h := http.Header{}
		for line := range strings.SplitSeq(lines, "\n") {
			if line != "" {
				h.Add(names[int(line[0]-'a')%len(names)], line[1:])
			}
		}
		got, err := ParseRequestHeaders(h)
		if err != nil {
			if !reflect.DeepEqual(got, RequestHeaders{}) || !errors.Is(err, ErrInvalidHeader) && !errors.Is(err, ErrUnsupportedProtocol) {
				t.Fatalf("%v: %+v %v", h, got, err)
			}
			return
		}
		for name, values := range h {
			if len(values) > 1 {
				t.Fatalf("%s came %d times and was accepted", name, len(values))
			}
		}
		out := http.Header{}
		if err := got.Apply(out); err != nil {
			t.Fatalf("%v was read as %+v, which cannot be written: %v", h, got, err)
		}
		if again, err := ParseRequestHeaders(out); err != nil || !reflect.DeepEqual(again, got) {
			t.Fatalf("%+v is read back as %+v (%v)", got, again, err)
		}
	})
}

// FuzzParseFenceToken: a token that is accepted names one resource, epoch and version,
// and no other text of the new form means the same.
func FuzzParseFenceToken(f *testing.F) {
	for _, s := range []string{"ft1.YQ.1.2", "ft1.YQ.01.2", "ft1.YR.1.2", "ft1.YQ==.1.2", "ft1..1.2", "ft1.YQ.1", "ft1.YQ.1.2.3", "ft1.YQ.-1.2", "ft1.YQ.18446744073709551616.2",
		"ft1.\rYQJ1.2.3", "ft1.\nYQJ1.2.3", "a:1:2", "a:b:1:2", ":1:2", "a:+1:2", "", "ft1.", "ft1._w.1.2", "\xe1:0:0"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		tok, err := ParseFenceToken(in)
		if err != nil {
			if tok != (FenceToken{}) || !errors.Is(err, ErrInvalidHeader) {
				t.Fatalf("%q: %+v %v", in, tok, err)
			}
			return
		}
		if tok.ResourceKey == "" {
			t.Fatalf("%q names no resource", in)
		}
		out := tok.String()
		if strings.HasPrefix(strings.TrimSpace(in), fenceV1Prefix) && out != strings.TrimSpace(in) {
			t.Fatalf("%q and %q are the same token", in, out)
		}
		if again, err := ParseFenceToken(out); err != nil || again != tok {
			t.Fatalf("%+v is read back as %+v (%v)", tok, again, err)
		}
	})
}
