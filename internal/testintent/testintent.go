// Package testintent gives the writes of tests an intent key. Seigo refuses a write
// that names no intent, and most tests are about something else. The key is made from
// the call, so that a test which sends the same call twice asks again, like a harness
// that repeats a request. Only tests import this package. A test about calls without a
// key uses None.
package testintent

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/sheringfords/seigo/internal/canonjson"
	"github.com/sheringfords/seigo/internal/protocol"
)

// None is a header that keeps a request as it is. It is not sent.
const None = "X-Test-Without-Intent-Key"

// Key names the intent of a call by what it asks for.
func Key(what string, body []byte) string {
	if canon, err := canonjson.JCS(body); err == nil {
		body = canon
	}
	sum := sha256.Sum256(append([]byte(what+"\x00"), body...))
	return "test-" + hex.EncodeToString(sum[:12])
}

// call reads a tools/call that has no key and no occurrence yet.
func call(raw []byte) (msg, params map[string]json.RawMessage, ok bool) {
	var method string
	if _, err := canonjson.JCS(raw); err != nil || canonjson.CheckExactEnvelopeMembers(raw) != nil {
		return nil, nil, false // the test is about how Seigo reads it
	}
	if json.Unmarshal(raw, &msg) != nil || json.Unmarshal(msg["method"], &method) != nil || method != canonjson.MCPToolsCall ||
		json.Unmarshal(msg["params"], &params) != nil || params == nil || bytes.Contains(params["_meta"], []byte("io.seigo/")) {
		return nil, nil, false
	}
	return msg, params, true
}

func callKey(target string, params map[string]json.RawMessage) string {
	return Key("mcp "+target+" "+string(params["name"]), params["arguments"])
}

// Add gives r a key, if it is a write to Seigo that has none.
func Add(r *http.Request) {
	if r.Header == nil {
		r.Header = http.Header{}
	}
	if _, none := r.Header[http.CanonicalHeaderKey(None)]; none {
		r.Header.Del(None)
		return
	}
	mcp := strings.HasPrefix(r.URL.Path, "/mcp/")
	if !mcp && !strings.HasPrefix(r.URL.Path, "/proxy/") || r.Body == nil && mcp ||
		r.Header.Get(protocol.HeaderKey) != "" || r.Header.Get(protocol.HeaderIdempotencyKey) != "" {
		return
	}
	switch r.Method {
	case "", http.MethodGet, http.MethodHead, http.MethodOptions:
		return
	}
	var body []byte
	if r.Body != nil {
		if r.ContentLength < 0 || r.ContentLength > 1<<20 {
			return // the test is about the body
		}
		var err error
		body, err = io.ReadAll(r.Body)
		_ = r.Body.Close()
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), failed{err}))
		if err != nil {
			return
		}
	}
	key := ""
	if !mcp {
		key = Key(r.Method+" "+r.URL.RequestURI(), body)
	} else if _, params, ok := call(body); ok {
		key = callKey(r.URL.Path, params)
	} else {
		return
	}
	r.Header.Set(protocol.HeaderKey, key)
}

type failed struct{ err error }

func (f failed) Read([]byte) (int, error) {
	if f.err == nil {
		return 0, io.EOF
	}
	return 0, f.err
}

type transport struct{ next http.RoundTripper }

// Transport adds a key to each write that next sends to Seigo.
func Transport(next http.RoundTripper) http.RoundTripper { return transport{next} }

func (t transport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	Add(r)
	return t.next.RoundTrip(r)
}

// Install makes every client of the test binary that has no transport of its own send
// keys. A TestMain calls it.
func Install() { http.DefaultTransport = Transport(http.DefaultTransport) }

// Line gives a tools/call of a stdio client a key. Every other line stays as it is.
func Line(line []byte) []byte {
	msg, params, ok := call(line)
	if !ok {
		return line
	}
	meta := map[string]json.RawMessage{}
	if raw, has := params["_meta"]; has && json.Unmarshal(raw, &meta) != nil {
		return line
	}
	meta[canonjson.MetaIntentKey], _ = json.Marshal(callKey("stdio", params))
	params["_meta"], _ = json.Marshal(meta)
	msg["params"], _ = json.Marshal(params)
	out, err := json.Marshal(msg)
	if err != nil {
		return line
	}
	return out
}

// Lines is r with Line applied to each line.
func Lines(r io.Reader) io.Reader {
	pr, pw := io.Pipe()
	go func() {
		in := bufio.NewReader(r)
		for {
			line, err := in.ReadBytes('\n')
			if len(line) > 0 {
				end := line[len(bytes.TrimRight(line, "\r\n")):]
				if _, werr := pw.Write(append(append([]byte(nil), Line(line[:len(line)-len(end)])...), end...)); werr != nil {
					return
				}
			}
			if err != nil {
				_ = pw.CloseWithError(err)
				return
			}
		}
	}()
	return pr
}

// Do sends r with c, with a key if it is a write that has none.
func Do(c *http.Client, r *http.Request) (*http.Response, error) {
	Add(r)
	return c.Do(r)
}
