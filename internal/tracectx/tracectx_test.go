package tracectx

import (
	"strings"
	"testing"
)

const (
	traceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	parent  = "00-" + traceID + "-00f067aa0ba902b7-01"
)

func TestTraceparent(t *testing.T) {
	for name, c := range map[string]struct {
		in   []string
		want string
	}{
		"version 00":                {[]string{parent}, parent},
		"space around it":           {[]string{" " + parent + "\t"}, parent},
		"other flags":               {[]string{parent[:53] + "fe"}, parent[:53] + "fe"},
		"later version":             {[]string{"01" + parent[2:]}, "01" + parent[2:]},
		"later version with more":   {[]string{"01" + parent[2:] + "-what"}, "01" + parent[2:] + "-what"},
		"none":                      {nil, ""},
		"empty":                     {[]string{""}, ""},
		"two headers":               {[]string{parent, parent}, ""},
		"two in one":                {[]string{parent + "," + parent}, ""},
		"version ff":                {[]string{"ff" + parent[2:]}, ""},
		"version 00 with more":      {[]string{parent + "-what"}, ""},
		"later version, no dash":    {[]string{"01" + parent[2:] + "what"}, ""},
		"later version, line break": {[]string{"01" + parent[2:] + "-a\r\nX: y"}, ""},
		"later version, too long":   {[]string{"01" + parent[2:] + "-" + strings.Repeat("a", 300)}, ""},
		"capital digits":            {[]string{strings.ToUpper(parent)}, ""},
		"trace ID of zeros":         {[]string{"00-" + strings.Repeat("0", 32) + parent[35:]}, ""},
		"span ID of zeros":          {[]string{parent[:36] + strings.Repeat("0", 16) + "-01"}, ""},
		"not hexadecimal":           {[]string{"00-" + strings.Repeat("g", 32) + parent[35:]}, ""},
		"flags not hexadecimal":     {[]string{parent[:53] + "0x"}, ""},
		"version not hexadecimal":   {[]string{"0x" + parent[2:]}, ""},
		"dash in another place":     {[]string{"00-" + traceID[:31] + "-a" + parent[36:]}, ""},
		"short":                     {[]string{parent[:54]}, ""},
	} {
		got := Parse(c.in, []string{"a=1"})
		if (got.State != "") != (c.want != "") {
			t.Errorf("%s: tracestate %q with traceparent %q", name, got.State, got.Parent)
		}
		if got.Parent != c.want {
			t.Errorf("%s: %q, want %q", name, got.Parent, c.want)
		}
		if want := map[bool]string{true: traceID}[c.want != ""]; got.TraceID() != want {
			t.Errorf("%s: the trace ID is %q, want %q", name, got.TraceID(), want)
		}
	}
}

func TestTracestate(t *testing.T) {
	members := func(n int) string {
		var out []string
		for i := range n {
			out = append(out, "k"+strings.Repeat("x", i)+"=v")
		}
		return strings.Join(out, ",")
	}
	for name, c := range map[string]struct {
		in   []string
		want string
	}{
		"one":              {[]string{"rojo=00f067aa0ba902b7"}, "rojo=00f067aa0ba902b7"},
		"several headers":  {[]string{"a=1", "b=2, c=3"}, "a=1,b=2, c=3"},
		"tenant":           {[]string{"0t@vendor=x y"}, "0t@vendor=x y"},
		"empty member":     {[]string{"a=1,,b=2"}, "a=1,,b=2"},
		"32 members":       {[]string{members(32)}, members(32)},
		"33 members":       {[]string{members(33)}, ""},
		"the same key":     {[]string{"a=1,a=2"}, ""},
		"no value":         {[]string{"a="}, ""},
		"no equals sign":   {[]string{"a"}, ""},
		"two equals signs": {[]string{"a=b=c"}, ""},
		"capital key":      {[]string{"A=1"}, ""},
		"no key":           {[]string{"=1"}, ""},
		"name with signs":  {[]string{"a_-*/9=1"}, "a_-*/9=1"},
		"long key at most": {[]string{strings.Repeat("a", 256) + "=1"}, strings.Repeat("a", 256) + "=1"},
		"long tenant":      {[]string{strings.Repeat("1", 241) + "@" + strings.Repeat("v", 14) + "=1"}, strings.Repeat("1", 241) + "@" + strings.Repeat("v", 14) + "=1"},
		"too long tenant":  {[]string{strings.Repeat("a", 242) + "@v=1"}, ""},
		"too long system":  {[]string{"a@" + strings.Repeat("v", 15) + "=1"}, ""},
		"no tenant":        {[]string{"@v=1"}, ""},
		"no system":        {[]string{"a@=1"}, ""},
		"digit in system":  {[]string{"a@1v=1"}, ""},
		"sign first":       {[]string{"_a=1"}, ""},
		// Level 2 allows these two.
		"digit first":  {[]string{"1a=1"}, ""},
		"two at signs": {[]string{"a@b@c=1"}, ""},
		"line break":   {[]string{"a=1\r\nX: y"}, ""},
		"not ASCII":    {[]string{"a=é"}, ""},
		"long key":     {[]string{strings.Repeat("a", 257) + "=1"}, ""},
		"long value":   {[]string{"a=" + strings.Repeat("a", 257)}, ""},
		"long list":    {[]string{strings.Repeat(",", maxState+1)}, ""},
	} {
		got := Parse([]string{parent}, c.in)
		if got.State != c.want || got.Parent != parent {
			t.Errorf("%s: %+v, want %q", name, got, c.want)
		}
		if got := Parse([]string{"bad"}, c.in); got != (Context{}) {
			t.Errorf("%s: a tracestate without a traceparent: %+v", name, got)
		}
	}
}

func TestInputsAndHeaders(t *testing.T) {
	for _, c := range []Context{{}, {Parent: parent}, {Parent: parent, State: "a=1"}} {
		inputs, headers := map[string]string{}, map[string]string{}
		c.Store(inputs)
		c.Headers(func(k, v string) { headers[k] = v })
		if got := FromInputs(inputs); got != c {
			t.Errorf("%+v is read back as %+v", c, got)
		}
		if len(headers) != len(inputs) || headers[HeaderParent] != c.Parent || headers[HeaderState] != c.State {
			t.Errorf("%+v has the headers %v", c, headers)
		}
	}
	if got := FromInputs(map[string]string{InputParent: "bad", InputState: "a=1"}); got != (Context{}) {
		t.Errorf("bad inputs: %+v", got)
	}
}

// FuzzTraceContext: whatever is accepted is safe in a header, has a trace ID, and is
// read back as the same.
func FuzzTraceContext(f *testing.F) {
	f.Add(parent, "rojo=00f067aa0ba902b7,congo=t61rcWkgMzE")
	f.Add("01"+parent[2:]+"-more", "a=1,,b@c=2")
	f.Add("ff"+parent[2:], "a=1,a=2")
	f.Add("00-00000000000000000000000000000000-0000000000000000-00", "=")
	f.Fuzz(func(t *testing.T, p, s string) {
		c := Parse([]string{p}, []string{s})
		if c.Parent == "" {
			if c != (Context{}) || c.TraceID() != "" {
				t.Fatalf("%+v without a traceparent", c)
			}
			return
		}
		if id := c.TraceID(); len(id) != 32 || !lowerHex(id) || strings.Trim(id, "0") == "" {
			t.Fatalf("the trace ID %q of %q", id, p)
		}
		for _, v := range []string{c.Parent, c.State} {
			if strings.ContainsFunc(v, func(r rune) bool { return r > '~' || r < ' ' && r != '\t' }) {
				t.Fatalf("%q is no value of a header", v)
			}
		}
		if again := Parse([]string{c.Parent}, []string{c.State}); again != c {
			t.Fatalf("%+v is read back as %+v", c, again)
		}
	})
}
