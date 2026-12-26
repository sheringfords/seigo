package shadow

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
)

const (
	neonTestKey = "napi_CANARY0123456789"
	neonParent  = "br-main-1"
	neonMade    = "br-copy-1"
)

// neonAPI is a server on loopback that answers like the API of Neon. Its
// branches are entries of a map.
type neonAPI struct {
	*httptest.Server
	mu       sync.Mutex
	branches map[string]neonBranch
	asked    []string // method and path
	created  []map[string]any
	roles    []map[string]any
	bad      string // the first request that did not look as it should
	polls    int
	uri      string
	// answer replaces an answer when it returns true.
	answer func(a *neonAPI, w http.ResponseWriter, r *http.Request) bool
}

func newNeonAPI(t *testing.T) *neonAPI {
	t.Helper()
	a := &neonAPI{branches: map[string]neonBranch{neonParent: {ID: neonParent, Name: "main", Default: true}},
		uri: "postgres://shop_owner:CANARYparent@ep-copy.neon.test/shop?sslmode=require"}
	a.Server = httptest.NewServer(http.HandlerFunc(a.serve))
	t.Cleanup(a.Close)
	return a
}

func (a *neonAPI) serve(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	path, ok := strings.CutPrefix(r.URL.Path, "/api/projects/calm-sea-1")
	a.asked = append(a.asked, r.Method+" "+path)
	if !ok || r.Header.Get("Authorization") != "Bearer "+neonTestKey {
		a.bad = r.Method + " " + r.URL.String()
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if a.answer != nil && a.answer(a, w, r) {
		return
	}
	a.normal(w, r, path)
}

func (a *neonAPI) normal(w http.ResponseWriter, r *http.Request, path string) {
	reply := func(code int, v any) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	id := strings.TrimPrefix(path, "/branches/")
	b, known := a.branches[id]
	switch {
	case r.Method == "POST" && path == "/branches/"+neonMade+"/roles":
		var in struct {
			Role map[string]any `json:"role"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		a.roles = append(a.roles, in.Role)
		reply(201, map[string]any{"role": map[string]any{"name": in.Role["name"], "password": "own"}, "operations": []neonOperation{{ID: "op-2", Status: "finished"}}})
	case r.Method == "POST" && path == "/branches":
		var in struct {
			Branch    map[string]any   `json:"branch"`
			Endpoints []map[string]any `json:"endpoints"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || len(in.Endpoints) != 1 || in.Endpoints[0]["type"] != "read_write" {
			a.bad = "the body of POST /branches"
		}
		a.created = append(a.created, in.Branch)
		b := neonBranch{ID: neonMade, Name: fmt.Sprint(in.Branch["name"]), ParentID: fmt.Sprint(in.Branch["parent_id"]), ParentLSN: "0/1A2B3C", State: "init"}
		a.branches[b.ID] = b
		reply(201, map[string]any{"branch": b, "endpoints": []neonEndpoint{{ID: "ep-copy", Host: "ep-copy.neon.test", BranchID: b.ID}},
			"operations": []neonOperation{{ID: "op-1", Status: "running"}, {ID: "op-2", Status: "finished"}}, "roles": []map[string]string{{"password": "CANARYrole"}}})
	case r.Method == "GET" && path == "/branches":
		var found []neonBranch
		for _, b := range a.branches {
			if strings.Contains(b.Name, r.URL.Query().Get("search")) {
				found = append(found, b)
			}
		}
		reply(200, map[string]any{"branches": found})
	case r.Method == "GET" && path == "/connection_uri":
		q := r.URL.Query()
		if q.Get("branch_id") != neonMade || q.Get("endpoint_id") != "ep-copy" || q.Get("database_name") != "shop" || q.Get("role_name") != "shop_owner" || q.Get("pooled") != "false" {
			a.bad = r.URL.String()
		}
		reply(200, map[string]string{"uri": a.uri})
	case r.Method == "GET" && path == "/operations/op-1":
		a.polls++
		status := "running"
		if a.polls > 1 {
			status = "finished"
		}
		reply(200, map[string]any{"operation": neonOperation{ID: "op-1", Status: status}})
	case r.Method == "GET" && known:
		reply(200, map[string]any{"branch": b})
	case r.Method == "DELETE" && known:
		delete(a.branches, id)
		reply(200, map[string]any{"branch": b, "operations": []neonOperation{}})
	default:
		reply(404, map[string]string{"code": "BRANCH_NOT_FOUND", "message": "CANARY of the server"})
	}
}

func (a *neonAPI) sawAny(prefix string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, x := range a.asked {
		if strings.HasPrefix(x, prefix) {
			return true
		}
	}
	return false
}

// copies counts what is there besides the parent.
func (a *neonAPI) copies() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := len(a.branches)
	if _, ok := a.branches[neonParent]; ok {
		n--
	}
	return n
}

func (a *neonAPI) open(t *testing.T, change ...func(*config.ShadowDatabase)) neonBranches {
	t.Helper()
	t.Setenv("NEON_TEST_KEY", neonTestKey)
	t.Setenv("NEON_TEST_DSN", "postgres://shop_owner:CANARYprod@ep-main-pooler.neon.test/shop?sslmode=require")
	c := &config.ShadowDatabase{Driver: "postgres", DSNEnv: "NEON_TEST_DSN", Branch: &config.ShadowBranch{Provider: "neon", APIKeyEnv: "NEON_TEST_KEY",
		APIURL: a.URL + "/api", ProjectID: "calm-sea-1", ParentBranchID: neonParent, ReadyTimeout: "5s"}}
	for _, f := range change {
		f(c)
	}
	n, err := openNeon(c)
	if err != nil {
		t.Fatal(err)
	}
	n.pause = time.Millisecond
	n.seal = func(_ context.Context, uri, name, password string) (dbAccess, error) {
		return n.access(uri, name, password)
	}
	return n
}

// madeAnswer is a good answer to POST /branches.
const madeAnswer = `{"branch":{"id":"br-copy-1","name":"seigo_shadow_0011","parent_id":"br-main-1","parent_lsn":"0/1A2B3C","x":0},"endpoints":[{"id":"ep-copy","host":"ep-copy.neon.test","branch_id":"br-copy-1"}]}`

// Every copy of a session is made of the point of the first one.
func TestNeonPinsThePoint(t *testing.T) {
	a := newNeonAPI(t)
	n := a.open(t)
	if b, err := n.Create(t.Context(), "seigo_shadow_0011", BranchBase{Point: "0/001A2B3C"}); err != nil || b.Base.Point != "0/1A2B3C" { // written in another way
		t.Errorf("%+v %v", b, err)
	}
	if err := n.Drop(t.Context(), "seigo_shadow_0011"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.Create(t.Context(), "seigo_shadow_0011", BranchBase{Point: "0/1A2B3D"}); err == nil || !strings.Contains(err.Error(), "another point") || a.copies() != 0 {
		t.Errorf("%v, %d left", err, a.copies())
	}
	for in, ok := range map[string]bool{"0/1": true, "FFFFFFFF/0": true, "0/0": false, "": false, "1": false, "0/": false, "0/1/2": false, "1FFFFFFFF/0": false, "0/x": false} {
		if _, err := parseLSN(in); (err == nil) != ok {
			t.Errorf("%q: %v", in, err)
		}
	}
}

// The address that leaves Seigo keeps the check of the server's certificate.
func TestNeonAddressChecksTheServer(t *testing.T) {
	n := newNeonAPI(t).open(t)
	b, err := n.Create(t.Context(), "seigo_shadow_0011", BranchBase{})
	if err != nil {
		t.Fatal(err)
	}
	_, u, cfg, err := parseDSN("x", b.Access.Database)
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("sslmode") != "verify-full" || u.Query().Get("sslrootcert") != "system" || cfg.TLSConfig == nil || cfg.TLSConfig.InsecureSkipVerify || cfg.TLSConfig.ServerName != "ep-copy.neon.test" || len(cfg.Fallbacks) != 0 {
		t.Errorf("sslmode %s, %d other ways", u.Query().Get("sslmode"), len(cfg.Fallbacks))
	}
}

// The creation works, its answer cannot be read, and the branch is not listed
// for a while.
func TestNeonDoubtfulCreation(t *testing.T) {
	const name = "seigo_shadow_0011"
	for what, spoil := range map[string]func(w http.ResponseWriter){
		"unreadable": func(w http.ResponseWriter) { w.WriteHeader(201); _, _ = w.Write([]byte("{")) },
		"too long": func(w http.ResponseWriter) {
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"x":"` + strings.Repeat("a", maxNeonAnswer) + `"}`))
		},
		"error": func(w http.ResponseWriter) { w.WriteHeader(504) },
		"lost": func(w http.ResponseWriter) {
			if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
				_ = c.Close()
			}
		},
	} {
		t.Run(what, func(t *testing.T) {
			a := newNeonAPI(t)
			hidden := true
			a.answer = func(a *neonAPI, w http.ResponseWriter, r *http.Request) bool {
				switch list := strings.HasSuffix(r.URL.Path, "/branches"); {
				case list && r.Method == "POST":
					a.normal(httptest.NewRecorder(), r, "/branches")
					spoil(w)
					return true
				case list && hidden:
					_, _ = w.Write([]byte(`{"branches":[]}`))
					return true
				}
				return false
			}
			p := a.open(t)
			if _, err := p.Create(t.Context(), name, BranchBase{}); !errors.Is(err, errUnsureCopy) || a.copies() != 1 {
				t.Fatalf("%v, %d branches", err, a.copies())
			}
			now := time.Now()
			m := &Manager{Options: Options{Now: func() time.Time { return now }}}
			s := &Session{Unsure: map[string]string{name: m.timestamp()}}
			if err := m.dropCopy(t.Context(), p, s, name); !errors.Is(err, errUnsureCopy) || !errors.Is(err, ErrState) || len(s.Unsure) != 1 {
				t.Errorf("not listed counts as removed: %v", err)
			}
			a.mu.Lock()
			hidden = false
			a.mu.Unlock()
			if err := m.dropCopy(t.Context(), p, s, name); err != nil || len(s.Unsure) != 0 || a.copies() != 0 {
				t.Errorf("%v, %v, %d branches", err, s.Unsure, a.copies())
			}
			// One that never turns up ends the doubt after a while.
			s.Unsure = map[string]string{name: m.timestamp()}
			now = now.Add(unsureQuiet)
			if err := m.dropCopy(t.Context(), p, s, name); err != nil || len(s.Unsure) != 0 {
				t.Errorf("%v", err)
			}
		})
	}
	// A refusal leaves no doubt, and a named branch needs no list.
	a := newNeonAPI(t)
	a.answer = func(a *neonAPI, w http.ResponseWriter, r *http.Request) bool {
		if r.Method == "POST" {
			w.WriteHeader(422)
		}
		return r.Method == "POST"
	}
	if _, err := a.open(t).Create(t.Context(), name, BranchBase{}); err == nil || errors.Is(err, errUnsureCopy) {
		t.Errorf("%v", err)
	}
	a = newNeonAPI(t)
	a.answer = func(a *neonAPI, w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/branches") && r.Method == "GET" {
			_, _ = w.Write([]byte(`{"branches":[]}`))
			return true
		}
		return false
	}
	n := a.open(t)
	n.seal = func(context.Context, string, string, string) (dbAccess, error) { return dbAccess{}, errors.New("no") }
	if _, err := n.Create(t.Context(), name, BranchBase{}); err == nil || errors.Is(err, errUnsureCopy) || a.copies() != 0 {
		t.Errorf("%v, %d left", err, a.copies())
	}
}

// wire passes connections on to PostgreSQL and keeps what the client says.
type wire struct {
	mu   sync.Mutex
	said bytes.Buffer
}

func (w *wire) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.said.Write(p)
}

func (w *wire) listen(t *testing.T, to string) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				up, err := net.Dial("tcp", to)
				if err != nil {
					return
				}
				defer up.Close()
				go func() { _, _ = io.Copy(c, up); _ = c.Close() }()
				_, _ = io.Copy(up, io.TeeReader(c, w))
			}()
		}
	}()
	return l.Addr().String()
}

func TestRolesTakeNoPassword(t *testing.T) {
	if err := (&dbConn{}).createRole(t.Context(), "x", "a password"); err == nil {
		t.Error("a password went into a statement")
	}
}

func TestNeonBranchLife(t *testing.T) {
	a := newNeonAPI(t)
	n := a.open(t)
	ctx := t.Context()
	base, err := n.Prepare(ctx)
	if err != nil || base.Source != neonParent {
		t.Fatalf("%+v %v", base, err)
	}
	const name = "seigo_shadow_0011"
	b, err := n.Create(ctx, name, base)
	if err != nil {
		t.Fatal(err)
	}
	if b.Base.Point != "0/1A2B3C" || strings.Contains(b.Access.Database, "CANARY") || !strings.Contains(b.Access.Database, name+":own@") {
		t.Errorf("%+v", b)
	}
	// The login is in no group. The API's default is one with many rights.
	if groups, ok := a.roles[0]["membership_roles"].([]any); !ok || len(groups) != 0 || a.roles[0]["name"] != name {
		t.Errorf("asked for the role %v", a.roles[0])
	}
	if info, err := n.Inspect(ctx, name); err != nil || info == nil || info.ID != neonMade {
		t.Errorf("%+v %v", info, err)
	}
	if err := n.Drop(ctx, name); err != nil || a.copies() != 0 {
		t.Errorf("drop: %v, %d left", err, a.copies())
	}
	if info, err := n.Inspect(ctx, name); err != nil || info != nil {
		t.Errorf("after the removal: %+v %v", info, err)
	}
	if err := n.Drop(ctx, name); err != nil { // again
		t.Error(err)
	}
	// The next copy of the session is made of the same point of the same parent.
	if _, err := n.Create(ctx, "seigo_verify_0011", b.Base); err != nil {
		t.Fatal(err)
	}
	if a.bad != "" || a.polls < 2 {
		t.Errorf("bad request %q, %d polls", a.bad, a.polls)
	}
	for i, want := range []any{nil, "0/1A2B3C"} {
		if got := a.created[i]; got["parent_id"] != neonParent || got["parent_lsn"] != want {
			t.Errorf("branch %d: %v", i, got)
		}
	}
}

// Whatever goes wrong, no branch stays, and no error shows the key, a password
// or a text of the server.
func TestNeonFailures(t *testing.T) {
	say := func(code int, body string) func(*neonAPI, http.ResponseWriter, *http.Request) bool {
		return func(_ *neonAPI, w http.ResponseWriter, _ *http.Request) bool {
			w.WriteHeader(code)
			_, _ = w.Write([]byte(body))
			return true
		}
	}
	type answer = func(*neonAPI, http.ResponseWriter, *http.Request) bool
	// at limits an answer to one request.
	at := func(request string, f answer) answer {
		return func(a *neonAPI, w http.ResponseWriter, r *http.Request) bool {
			return r.Method+" "+strings.TrimPrefix(r.URL.Path, "/api/projects/calm-sea-1") == request && f(a, w, r)
		}
	}
	// after lets the request have its effect and spoils the answer.
	after := func(f answer) answer {
		return func(a *neonAPI, w http.ResponseWriter, r *http.Request) bool {
			a.normal(httptest.NewRecorder(), r, strings.TrimPrefix(r.URL.Path, "/api/projects/calm-sea-1"))
			return f(a, w, r)
		}
	}
	hangUp := func(_ *neonAPI, w http.ResponseWriter, _ *http.Request) bool {
		if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
			_ = c.Close()
		}
		return true
	}
	uri := func(s string) answer {
		return at("GET /connection_uri", say(200, `{"uri":"`+s+`"}`))
	}
	parent := func(b neonBranch) answer {
		raw, _ := json.Marshal(map[string]any{"branch": b})
		return at("GET /branches/"+neonParent, say(200, string(raw)))
	}
	for name, c := range map[string]struct {
		answer answer
		want   string
	}{
		"unauthorized":     {say(401, `{"code":"UNAUTHORIZED","message":"CANARY"}`), "status 401 (UNAUTHORIZED)"},
		"no parent":        {at("GET /branches/"+neonParent, say(404, `{}`)), "does not exist"},
		"another parent":   {parent(neonBranch{ID: "br-x"}), "another branch"},
		"a copy as parent": {parent(neonBranch{ID: neonParent, Name: "seigo_shadow_1", ParentID: "br-x"}), "itself a copy"},
		"limit reached":    {at("POST /branches", say(422, `{"code":"BRANCHES_LIMIT_EXCEEDED","message":"CANARY"}`)), "BRANCHES_LIMIT_EXCEEDED"},
		"code with a text": {at("POST /branches", say(400, `{"code":"no CANARY here"}`)), "status 400"},
		"server error":     {at("POST /branches", say(500, `CANARY`)), "status 500"},
		"error, but made":  {at("POST /branches", after(say(502, `CANARY`))), "status 502"},
		"lost answer":      {at("POST /branches", after(hangUp)), "broke off"},
		"unreadable":       {at("POST /branches", after(say(201, `CANARY{`))), "cannot be read"},
		"too long":         {at("POST /branches", after(say(201, `{"x":"`+strings.Repeat("a", maxNeonAnswer)+`"}`))), "cannot be read"},
		"no endpoint":      {at("POST /branches", after(say(201, `{"branch":{"id":"br-copy-1","name":"seigo_shadow_0011","parent_id":"br-main-1"}}`))), "another branch than was asked for"},
		"another source":   {at("POST /branches", after(say(201, `{"branch":{"id":"br-copy-1","name":"seigo_shadow_0011","parent_id":"br-x"},"endpoints":[{"id":"ep-copy","host":"h","branch_id":"br-copy-1"}]}`))), "another branch than was asked for"},
		"the parent":       {at("POST /branches", after(say(201, `{"branch":{"id":"br-main-1","name":"seigo_shadow_0011","parent_id":"br-main-1"},"endpoints":[{"id":"ep","host":"h","branch_id":"br-main-1"}]}`))), "another branch than was asked for"},
		"failed operation": {at("GET /operations/op-1", say(200, `{"operation":{"id":"op-1","status":"failed"}}`)), "could not finish"},
		"other operation":  {at("GET /operations/op-1", say(200, `{"operation":{"id":"op-9","status":"finished"}}`)), "another operation"},
		"never ready":      {at("GET /operations/op-1", say(200, `{"operation":{"id":"op-1","status":"running"}}`)), "not ready in time"},
		"always locked":    {at("GET /operations/op-1", say(423, `{}`)), "status 423"},
		"no point":         {at("POST /branches", after(say(201, strings.Replace(madeAnswer, `"parent_lsn":"0/1A2B3C",`, "", 1)))), "no log position"},
		"a strange point":  {at("POST /branches", after(say(201, strings.Replace(madeAnswer, "0/1A2B3C", "CANARY", 1)))), "no log position"},
		"no login":         {at("POST /branches/"+neonMade+"/roles", say(422, `{"message":"CANARY"}`)), "status 422"},
		"no password":      {at("POST /branches/"+neonMade+"/roles", say(201, `{"role":{"name":"seigo_shadow_0011"}}`)), "made no login"},
		"another login":    {at("POST /branches/"+neonMade+"/roles", say(201, `{"role":{"name":"x","password":"CANARY"}}`)), "made no login"},
		"no address":       {at("GET /connection_uri", say(500, `CANARY`)), "status 500"},
		"production":       {uri("postgres://shop_owner:CANARY@ep-main.neon.test/shop"), "another database"},
		"another database": {uri("postgres://shop_owner:CANARY@ep-copy.neon.test/other"), "another database"},
		"two hosts":        {uri("postgres://shop_owner:CANARY@ep-copy.neon.test,ep-main.neon.test/shop"), "host"},
		"production as endpoint": {func(a *neonAPI, w http.ResponseWriter, r *http.Request) bool {
			if r.Method == "POST" {
				rec := httptest.NewRecorder()
				a.normal(rec, r, "/branches")
				w.WriteHeader(201)
				_, _ = w.Write([]byte(strings.ReplaceAll(rec.Body.String(), "ep-copy.neon.test", "ep-main.neon.test")))
				return true
			}
			return uri("postgres://shop_owner:CANARY@ep-main.neon.test/shop")(a, w, r)
		}, "production's address"},
	} {
		t.Run(name, func(t *testing.T) {
			a := newNeonAPI(t)
			a.answer = c.answer
			n := a.open(t)
			n.ready = 300 * time.Millisecond
			sealed := false
			n.seal = func(context.Context, string, string, string) (dbAccess, error) { sealed = true; return dbAccess{}, nil }
			_, err := n.Create(t.Context(), "seigo_shadow_0011", BranchBase{})
			if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "CANARY") || strings.Contains(err.Error(), a.URL) {
				t.Errorf("%v, want %q", err, c.want)
			}
			if sealed || a.copies() != 0 || a.sawAny("DELETE /branches/"+neonParent) {
				t.Errorf("sealed %v, %d branches left", sealed, a.copies())
			}
		})
	}
	t.Run("the login fails", func(t *testing.T) {
		a := newNeonAPI(t)
		n := a.open(t)
		n.seal = func(context.Context, string, string, string) (dbAccess, error) {
			return dbAccess{}, errors.New("no login")
		}
		if _, err := n.Create(t.Context(), "seigo_shadow_0011", BranchBase{}); err == nil || a.copies() != 0 {
			t.Errorf("%v, %d left", err, a.copies())
		}
	})
	t.Run("the caller goes away", func(t *testing.T) {
		a := newNeonAPI(t)
		n := a.open(t)
		ctx, cancel := context.WithCancel(t.Context())
		n.seal = func(context.Context, string, string, string) (dbAccess, error) {
			cancel()
			return dbAccess{}, ctx.Err()
		}
		if _, err := n.Create(ctx, "seigo_shadow_0011", BranchBase{}); !errors.Is(err, context.Canceled) || a.copies() != 0 {
			t.Errorf("%v, %d left", err, a.copies())
		}
	})
}

// The key goes to the configured address only.
func TestNeonFollowsNoRedirect(t *testing.T) {
	got := make(chan string, 10)
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got <- r.Header.Get("Authorization") }))
	defer other.Close()
	for _, code := range []int{301, 302, 307, 308} {
		a := newNeonAPI(t)
		a.answer = func(_ *neonAPI, w http.ResponseWriter, r *http.Request) bool {
			http.Redirect(w, r, other.URL+r.URL.Path, code)
			return true
		}
		if _, err := a.open(t).Prepare(t.Context()); err == nil || !strings.Contains(err.Error(), fmt.Sprint("status ", code)) {
			t.Errorf("%d: %v", code, err)
		}
	}
	if len(got) != 0 {
		t.Errorf("another server was asked with %q", <-got)
	}
}

// A silent server does not hold a session for ever, and a busy one is asked
// again.
func TestNeonWaits(t *testing.T) {
	a := newNeonAPI(t)
	busy := map[string]int{}
	a.answer = func(_ *neonAPI, w http.ResponseWriter, r *http.Request) bool {
		key := r.Method + r.URL.Path
		busy[key]++
		if codes := []int{423, 429}; busy[key] <= len(codes) {
			w.WriteHeader(codes[busy[key]-1])
			return true
		}
		return false
	}
	n := a.open(t)
	if _, err := n.Create(t.Context(), "seigo_shadow_0011", BranchBase{}); err != nil || len(a.created) != 1 {
		t.Errorf("%v, %d created", err, len(a.created))
	}
	if err := n.Drop(t.Context(), "seigo_shadow_0011"); err != nil || a.copies() != 0 {
		t.Errorf("%v", err)
	}

	stop := make(chan struct{})
	silent := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-stop }))
	defer silent.Close()
	defer close(stop)
	n = a.open(t, func(c *config.ShadowDatabase) { c.Branch.APIURL = silent.URL })
	if n.client.Timeout != neonRequestTimeout {
		t.Errorf("requests have a limit of %s", n.client.Timeout)
	}
	n.client.Timeout = 50 * time.Millisecond
	if _, err := n.Prepare(t.Context()); !errors.Is(err, errNeonLost) || strings.Contains(err.Error(), silent.URL) {
		t.Errorf("%v", err)
	}
}

// Seigo removes a branch only if everything says that Seigo made it.
func TestNeonRemovesOnlyCopies(t *testing.T) {
	const name = "seigo_shadow_0011"
	for what, b := range map[string]neonBranch{
		"default":        {ID: "br-x", Name: name, ParentID: neonParent, Default: true},
		"primary":        {ID: "br-x", Name: name, ParentID: neonParent, Primary: true},
		"protected":      {ID: "br-x", Name: name, ParentID: neonParent, Protected: true},
		"another parent": {ID: "br-x", Name: name, ParentID: "br-y"},
		"the parent":     {ID: neonParent, Name: name, ParentID: neonParent},
	} {
		a := newNeonAPI(t)
		a.branches[b.ID] = b
		if err := a.open(t).Drop(t.Context(), name); err == nil || a.sawAny("DELETE") {
			t.Errorf("%s: %v", what, err)
		}
	}
	a := newNeonAPI(t)
	if err := a.open(t).Drop(t.Context(), "main"); err == nil || a.sawAny("") {
		t.Errorf("a foreign name: %v", err)
	}
	// A longer name is another branch, and the list may have several pages.
	a.branches["br-long"] = neonBranch{ID: "br-long", Name: name + "22", ParentID: neonParent}
	if err := a.open(t).Drop(t.Context(), name); err != nil || a.sawAny("DELETE") {
		t.Errorf("a longer name: %v", err)
	}
	a.branches["br-right"] = neonBranch{ID: "br-right", Name: name, ParentID: neonParent}
	a.answer = func(a *neonAPI, w http.ResponseWriter, r *http.Request) bool {
		if r.Method != "GET" || !strings.HasSuffix(r.URL.Path, "/branches") || r.URL.Query().Get("cursor") != "" {
			return false
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"branches": []neonBranch{a.branches["br-long"]}, "pagination": map[string]string{"next": "2"}})
		return true
	}
	if err := a.open(t).Drop(t.Context(), name); err != nil || a.copies() != 1 || a.sawAny("DELETE /branches/br-long") {
		t.Errorf("the second page: %v, %d left", err, a.copies())
	}
	// The API answers a removal before it is done.
	a = newNeonAPI(t)
	a.branches["br-x"] = neonBranch{ID: "br-x", Name: name, ParentID: neonParent}
	a.answer = func(_ *neonAPI, w http.ResponseWriter, r *http.Request) bool {
		if r.Method == "DELETE" {
			_, _ = w.Write([]byte(`{}`))
		}
		return r.Method == "DELETE"
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if err := a.open(t).Drop(ctx, name); err == nil {
		t.Error("a branch that stays counts as removed")
	}
}

func TestNeonKeyAndTransport(t *testing.T) {
	a := newNeonAPI(t)
	n := a.open(t)
	tr := n.client.Transport.(*http.Transport)
	if tr.Proxy != nil || tr.TLSClientConfig.MinVersion < 0x0303 || tr.TLSClientConfig.InsecureSkipVerify {
		t.Error("the transport is open to others")
	}
	// A certificate that nobody knows.
	secure := httptest.NewTLSServer(http.HandlerFunc(a.serve))
	defer secure.Close()
	if _, err := a.open(t, func(c *config.ShadowDatabase) { c.Branch.APIURL = secure.URL + "/api" }).Prepare(t.Context()); !errors.Is(err, errNeonLost) || len(a.asked) != 0 {
		t.Errorf("%v, %v", err, a.asked)
	}
	place := must(n.Place())
	if other := must(a.open(t, func(c *config.ShadowDatabase) { c.Branch.ProjectID = "other" }).Place()); other == place {
		t.Error("two projects are one place")
	}
	c := &config.ShadowDatabase{Driver: "postgres", DSNEnv: "NEON_TEST_DSN", Branch: &config.ShadowBranch{Provider: "neon", APIKeyEnv: "NEON_TEST_KEY"}}
	for _, key := range []string{"", " ", "CANARY\nX: y", "CANARYé"} {
		t.Setenv("NEON_TEST_KEY", key)
		if _, err := openNeon(c); err == nil || strings.Contains(err.Error(), "CANARY") {
			t.Errorf("key %q: %v", key, err)
		}
	}
}

// TestShadowNeonLoginPostgres seals a database that plays the new branch. Its
// owner is like a role of Neon: it makes roles and is no superuser.
func TestShadowNeonLoginPostgres(t *testing.T) {
	root := openCluster(t)
	ctx := t.Context()
	root.drops("DROP DATABASE IF EXISTS neon_shop WITH (FORCE)", "DROP DATABASE IF EXISTS neon_other WITH (FORCE)",
		"DROP ROLE IF EXISTS seigo_shadow_neon", "DROP ROLE IF EXISTS seigo_shadow_neon_owner", "DROP ROLE IF EXISTS neon_app", "DROP ROLE IF EXISTS neon_owner")
	root.run("CREATE ROLE neon_owner LOGIN CREATEDB CREATEROLE BYPASSRLS PASSWORD 'CANARYparent'", "CREATE DATABASE neon_shop OWNER neon_owner", "CREATE DATABASE neon_other OWNER neon_owner",
		"REVOKE CONNECT ON DATABASE neon_other FROM PUBLIC")
	// As with Neon, the API and not the owner makes the login.
	const login = "CREATE ROLE seigo_shadow_neon LOGIN PASSWORD 'CANARYcopy'"
	root.run(login)
	w := &wire{}
	u, err := url.Parse(root.address("neon_owner", "CANARYparent", "neon_shop"))
	if err != nil {
		t.Fatal(err)
	}
	u.Host = w.listen(t, u.Host)
	uri := u.String()
	owner := root.connect(uri)
	owner.run("CREATE ROLE neon_app", "GRANT neon_app TO neon_owner", "CREATE TABLE invoices (id serial PRIMARY KEY, cents int)", "INSERT INTO invoices (cents) VALUES (5)",
		"CREATE FUNCTION f() RETURNS int LANGUAGE sql SECURITY DEFINER AS 'SELECT 1'", "ALTER FUNCTION f() OWNER TO neon_owner")
	t.Setenv("NEON_TEST_KEY", neonTestKey)
	t.Setenv("NEON_TEST_DSN", "postgres://neon_owner:CANARYparent@production.invalid/neon_shop")
	n, err := openNeon(&config.ShadowDatabase{Driver: "postgres", DSNEnv: "NEON_TEST_DSN", Branch: &config.ShadowBranch{Provider: "neon", APIKeyEnv: "NEON_TEST_KEY"}})
	if err != nil {
		t.Fatal(err)
	}
	n.pause = time.Millisecond
	access, err := n.sealBranch(ctx, uri, "seigo_shadow_neon", "CANARYcopy")
	if err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	if said := w.said.String(); !strings.Contains(said, "CREATE ROLE") || strings.Contains(said, "CANARY") || strings.Contains(strings.ToUpper(said), "PASSWORD '") {
		t.Error("a password is in the statements, or nothing was recorded")
	}
	w.mu.Unlock()
	u, err = url.Parse(access.Database)
	if err != nil || u.User.Username() != "seigo_shadow_neon" || strings.Contains(access.Database, "CANARYparent") {
		t.Fatalf("the agent gets the login %s", u.User.Username())
	}
	agent := root.connect(access.Database)
	agent.run("ALTER TABLE invoices ADD COLUMN x int", "UPDATE invoices SET cents = 6", "CREATE TABLE more (id int)", "DROP FUNCTION f()")
	if got := agent.text("SELECT concat_ws(' ', rolsuper, rolcreaterole, rolcreatedb, rolbypassrls, (SELECT datconnlimit FROM pg_database WHERE datname=current_database()), pg_has_role(current_user, 'neon_owner', 'MEMBER'), current_setting('statement_timeout')) FROM pg_roles WHERE rolname=current_user"); got != "f f f f 16 f 2min" {
		t.Errorf("the login of the copy is %s", got)
	}
	u.Path = "/neon_other"
	if c, err := openConn(ctx, "postgres", u.String()); err == nil {
		c.close()
		t.Error("the login of the copy opens another database of the branch")
	}
	if got := root.text("SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname='neon_other'"); got != "neon_owner" {
		t.Errorf("neon_other went to %s", got)
	}
	if os.Getenv("SEIGO_SHADOW_PG_BIN") == "" {
		t.Error("SEIGO_SHADOW_PG_BIN is not set")
	}

	// A database that stays open to everybody refuses the branch.
	agent.close()
	owner.close()
	const again = "DROP ROLE IF EXISTS seigo_shadow_neon_owner"
	root.run("DROP DATABASE neon_shop WITH (FORCE)", again, "CREATE DATABASE neon_shop OWNER neon_owner", "DROP DATABASE neon_other WITH (FORCE)", "CREATE DATABASE neon_other")
	if _, err := n.sealBranch(ctx, uri, "seigo_shadow_neon", "CANARYcopy"); err == nil || !strings.Contains(err.Error(), "neon_other") {
		t.Errorf("%v", err)
	}
	// Nor one that would take part in replication.
	root.run("DROP DATABASE neon_other WITH (FORCE)", "DROP DATABASE neon_shop WITH (FORCE)", again, "CREATE DATABASE neon_shop OWNER neon_owner")
	inside := root.connect(root.address("", "", "neon_shop"))
	inside.run("CREATE SUBSCRIPTION branch_test CONNECTION 'host=127.0.0.1 port=1' PUBLICATION p WITH (connect = false)")
	_, err = n.sealBranch(ctx, uri, "seigo_shadow_neon", "CANARYcopy")
	inside.run("ALTER SUBSCRIPTION branch_test SET (slot_name = NONE)", "DROP SUBSCRIPTION branch_test")
	if err == nil || !strings.Contains(err.Error(), "subscription") {
		t.Errorf("%v", err)
	}
	// Nor a login that got more than it should.
	for give, take := range map[string]string{"ALTER ROLE seigo_shadow_neon CREATEDB": "ALTER ROLE seigo_shadow_neon NOCREATEDB", "ALTER ROLE seigo_shadow_neon BYPASSRLS": "ALTER ROLE seigo_shadow_neon NOBYPASSRLS",
		"GRANT pg_read_all_data TO seigo_shadow_neon": "REVOKE pg_read_all_data FROM seigo_shadow_neon"} {
		root.run(again, give)
		if _, err := n.sealBranch(ctx, uri, "seigo_shadow_neon", "CANARYcopy"); err == nil || !strings.Contains(err.Error(), "more rights") {
			t.Errorf("%s: %v", give, err)
		}
		root.run(take)
	}
}
