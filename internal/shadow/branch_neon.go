package shadow

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sheringfords/seigo/internal/config"
)

// neonBranches makes copy-on-write branches with the API of Neon, or of a
// service that speaks the same API. The parent branch's compute does no work
// for them.
//
// A branch has the roles of its parent, with the same passwords. So the login
// that comes with it opens production too. It never leaves this file: Seigo
// uses it once, to give the copy to a login that exists on the new branch only.
type neonBranches struct {
	api     string
	key     string
	project string
	parent  string
	ready   time.Duration
	// production is the address that no branch may have.
	production     *pgx.ConnConfig
	database, role string

	client *http.Client
	pause  time.Duration // between two questions
	// seal gives the branch to its own login, which has the password. uri has
	// the inherited one. Tests without a PostgreSQL server replace it.
	seal func(ctx context.Context, uri, name, password string) (dbAccess, error)
}

const (
	neonRequestTimeout = 30 * time.Second
	maxNeonAnswer      = 4 << 20
	// neonNames starts the names of the branches that Seigo makes and removes.
	neonNames = "seigo_"
)

var (
	neonBranchID = regexp.MustCompile(`^br-[a-z0-9-]{1,60}$`)
	neonSafeID   = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	neonCode     = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
)

func openNeon(c *config.ShadowDatabase) (neonBranches, error) {
	b := c.Branch
	key := strings.TrimSpace(os.Getenv(b.APIKeyEnv))
	if key == "" {
		return neonBranches{}, fmt.Errorf("shadow: environment variable %s is not set", b.APIKeyEnv)
	}
	if strings.ContainsFunc(key, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return neonBranches{}, fmt.Errorf("shadow: %s does not hold an API key", b.APIKeyEnv)
	}
	_, _, prod, err := readDSN(c.DSNEnv)
	if err != nil {
		return neonBranches{}, err
	}
	n := neonBranches{api: strings.TrimRight(b.APIURL, "/"), key: key, project: b.ProjectID, parent: b.ParentBranchID,
		production: prod, database: prod.Database, role: prod.User, pause: time.Second,
		client: &http.Client{Timeout: neonRequestTimeout,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DisableKeepAlives: true}, // no proxy from the environment
			// A redirect would take the key to another address.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if n.api == "" {
		n.api = config.NeonAPIURL
	}
	if n.ready, err = b.ReadyTimeoutDuration(); err != nil {
		return neonBranches{}, err
	}
	n.seal = n.sealBranch
	return n, nil
}

func (n neonBranches) Kind() string { return config.BranchNeon }

func (n neonBranches) Place() (string, error) {
	return digest("seigo.shadow-copies.v1", []any{config.BranchNeon, n.api, n.project, n.parent})
}

// The parts of the API's answers that Seigo reads.
type (
	neonBranch struct {
		ID        string `json:"id"`
		Name      string `json:"name"`
		ParentID  string `json:"parent_id"`
		ParentLSN string `json:"parent_lsn"`
		State     string `json:"current_state"`
		Default   bool   `json:"default"`
		Primary   bool   `json:"primary"`
		Protected bool   `json:"protected"`
	}
	neonEndpoint struct {
		ID       string `json:"id"`
		Host     string `json:"host"`
		BranchID string `json:"branch_id"`
	}
	neonOperation struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
)

// neonError is a refusal of the API. Its message is not repeated, because
// nobody knows what is in it.
type neonError struct {
	status int
	code   string
}

func (e *neonError) Error() string {
	s := fmt.Sprintf("shadow: the branch API answered with status %d", e.status)
	if e.code != "" {
		s += " (" + e.code + ")"
	}
	return s
}

// parseLSN reads a log position such as 0/1A2B3C.
func parseLSN(s string) (uint64, error) {
	hi, lo, ok := strings.Cut(s, "/")
	a, err1 := strconv.ParseUint(hi, 16, 32)
	b, err2 := strconv.ParseUint(lo, 16, 32)
	if !ok || err1 != nil || err2 != nil || a == 0 && b == 0 {
		return 0, errors.New("shadow: the branch API gave no log position of the parent, so the next copy could be another one")
	}
	return a<<32 | b, nil
}

// errNeonLost: the request may or may not have had an effect.
var errNeonLost = errors.New("shadow: the branch API cannot be reached, or broke off")

// refusedNeon: the API said that it did not do it.
func refusedNeon(err error) bool {
	var e *neonError
	return errors.As(err, &e) && e.status < 500
}

func isNeonStatus(err error, status int) bool {
	var e *neonError
	return errors.As(err, &e) && e.status == status
}

// call sends one request. It repeats what the API refused only for now: 423
// (another operation runs), 429 and, if it changes nothing, 503.
func (n neonBranches) call(ctx context.Context, method, path string, query url.Values, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	address := n.api + "/projects/" + url.PathEscape(n.project) + path
	if len(query) > 0 {
		address += "?" + query.Encode()
	}
	for wait := n.pause; ; wait = min(2*wait, 10*time.Second) {
		err := n.once(ctx, method, address, body, out)
		if !isNeonStatus(err, http.StatusLocked) && !isNeonStatus(err, http.StatusTooManyRequests) &&
			!(isNeonStatus(err, http.StatusServiceUnavailable) && method != http.MethodPost) {
			return err
		}
		if n.sleep(ctx, wait) != nil {
			return errors.Join(err, ctx.Err())
		}
	}
}

func (n neonBranches) once(ctx context.Context, method, address string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(body))
	if err != nil {
		return errors.New("shadow: the address of the branch API is invalid")
	}
	req.Header.Set("Authorization", "Bearer "+n.key)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "seigo")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := n.client.Do(req)
	if err != nil { // its text has the address
		if ctx.Err() != nil {
			return errors.Join(errNeonLost, ctx.Err())
		}
		return errNeonLost
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxNeonAnswer+1))
	if resp.StatusCode < 200 || resp.StatusCode > 299 { // also every redirect
		e := &neonError{status: resp.StatusCode}
		var said struct {
			Code string `json:"code"`
		}
		if json.Unmarshal(raw, &said) == nil && neonCode.MatchString(said.Code) && said.Code != n.key {
			e.code = said.Code
		}
		return e
	}
	if err != nil {
		return errNeonLost
	}
	if out == nil {
		return nil
	}
	if len(raw) > maxNeonAnswer || json.Unmarshal(raw, out) != nil {
		return errors.New("shadow: the branch API gave an answer that cannot be read")
	}
	return nil
}

func (n neonBranches) sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

func (n neonBranches) branch(ctx context.Context, id string) (neonBranch, error) {
	var got struct {
		Branch neonBranch `json:"branch"`
	}
	if err := n.call(ctx, http.MethodGet, "/branches/"+url.PathEscape(id), nil, nil, &got); err != nil {
		return neonBranch{}, err
	}
	if got.Branch.ID != id {
		return neonBranch{}, errors.New("shadow: the branch API answered about another branch")
	}
	return got.Branch, nil
}

// Prepare checks the parent. A branch of a session's branch would hold what
// another agent wrote.
func (n neonBranches) Prepare(ctx context.Context) (BranchBase, error) {
	b, err := n.branch(ctx, n.parent)
	if isNeonStatus(err, http.StatusNotFound) {
		return BranchBase{}, fmt.Errorf("shadow: the parent branch %s does not exist: %w", n.parent, err)
	}
	if err != nil {
		return BranchBase{}, err
	}
	if strings.HasPrefix(b.Name, neonNames) {
		return BranchBase{}, fmt.Errorf("shadow: the parent branch %s is itself a copy that Seigo made", n.parent)
	}
	return BranchBase{Source: n.parent}, nil
}

func (n neonBranches) Create(ctx context.Context, name string, base BranchBase) (_ *DBBranch, err error) {
	if _, err := n.Prepare(ctx); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, n.ready)
	defer cancel()
	want := map[string]any{"parent_id": n.parent, "name": name}
	if base.Point != "" { // what the session's first copy was made of
		want["parent_lsn"] = base.Point
	}
	var made struct {
		Branch     neonBranch      `json:"branch"`
		Endpoints  []neonEndpoint  `json:"endpoints"`
		Operations []neonOperation `json:"operations"`
	}
	id, unsure := "", true
	defer func() {
		if err != nil {
			err = errors.Join(err, n.undo(ctx, name, id, unsure))
		}
	}()
	if err := n.call(ctx, http.MethodPost, "/branches", nil, map[string]any{"branch": want, "endpoints": []any{map[string]any{"type": "read_write"}}}, &made); err != nil {
		unsure = !refusedNeon(err)
		return nil, err
	}
	b := made.Branch
	if neonBranchID.MatchString(b.ID) && b.ID != n.parent && b.ParentID == n.parent && b.Name == name {
		id = b.ID
	}
	if id == "" ||
		len(made.Endpoints) != 1 || made.Endpoints[0].BranchID != b.ID || !neonSafeID.MatchString(made.Endpoints[0].ID) {
		return nil, errors.New("shadow: the branch API made another branch than was asked for")
	}
	at, err := parseLSN(b.ParentLSN)
	if err != nil {
		return nil, err
	}
	if base.Point != "" {
		if want, err := parseLSN(base.Point); err != nil || at != want {
			return nil, errors.New("shadow: the branch API made a branch of another point than the session's first copy")
		}
	}
	endpoint := made.Endpoints[0]
	for _, op := range made.Operations {
		if err := n.finished(ctx, op); err != nil {
			return nil, err
		}
	}
	var conn struct {
		URI string `json:"uri"`
	}
	if err := n.call(ctx, http.MethodGet, "/connection_uri", url.Values{"branch_id": {b.ID}, "endpoint_id": {endpoint.ID},
		"database_name": {n.database}, "role_name": {n.role}, "pooled": {"false"}}, nil, &conn); err != nil {
		return nil, err
	}
	uri, err := n.checkURI(conn.URI, endpoint.Host)
	if err != nil {
		return nil, err
	}
	password, err := n.login(ctx, b.ID, name)
	if err != nil {
		return nil, err
	}
	access, err := n.seal(ctx, uri, name, password)
	if err != nil {
		return nil, err
	}
	base.Source, base.Point = n.parent, b.ParentLSN
	return &DBBranch{Name: name, Access: access, Base: base}, nil
}

// login makes the login of a copy with the API, which invents the password. In
// SQL, Neon takes no verifier, and a password there would reach the server's
// log. Without membership_roles the API would put it into neon_superuser, which
// makes databases and roles and ignores row security.
func (n neonBranches) login(ctx context.Context, id, name string) (string, error) {
	var made struct {
		Role struct {
			Name     string `json:"name"`
			Password string `json:"password"`
		} `json:"role"`
		Operations []neonOperation `json:"operations"`
	}
	if err := n.call(ctx, http.MethodPost, "/branches/"+url.PathEscape(id)+"/roles", nil,
		map[string]any{"role": map[string]any{"name": name, "membership_roles": []string{}}}, &made); err != nil {
		return "", err
	}
	if made.Role.Name != name || made.Role.Password == "" {
		return "", errors.New("shadow: the branch API made no login for the copy")
	}
	for _, op := range made.Operations {
		if err := n.finished(ctx, op); err != nil {
			return "", err
		}
	}
	return made.Role.Password, nil
}

// finished waits for one operation of the API.
func (n neonBranches) finished(ctx context.Context, op neonOperation) error {
	for {
		switch op.Status {
		case "finished", "skipped":
			return nil
		case "failed", "error", "cancelled":
			return errors.New("shadow: the branch API could not finish the branch")
		}
		if !neonSafeID.MatchString(op.ID) {
			return errors.New("shadow: the branch API gave an answer that cannot be read")
		}
		if err := n.sleep(ctx, n.pause); err != nil {
			return fmt.Errorf("shadow: the new database branch was not ready in time: %w", err)
		}
		var got struct {
			Operation neonOperation `json:"operation"`
		}
		if err := n.call(ctx, http.MethodGet, "/operations/"+op.ID, nil, nil, &got); err != nil {
			if ctx.Err() != nil {
				return fmt.Errorf("shadow: the new database branch was not ready in time: %w", err)
			}
			return err
		}
		if got.Operation.ID != op.ID {
			return errors.New("shadow: the branch API answered about another operation")
		}
		op = got.Operation
	}
}

// checkURI makes sure that the address leads to the new branch, before any
// statement is sent there, and that nobody else can listen in or answer.
func (n neonBranches) checkURI(uri, host string) (string, error) {
	_, u, cfg, err := parseDSN("the branch's address", uri)
	if err != nil {
		return "", err
	}
	if host == "" || cfg.Host != host || cfg.Database != n.database || cfg.User != n.role {
		return "", errors.New("shadow: the branch API gave the address of another database")
	}
	if directHost(cfg.Host) == directHost(n.production.Host) {
		return "", errors.New("shadow: the branch API gave production's address for a copy")
	}
	if ip := net.ParseIP(cfg.Host); ip != nil && ip.IsLoopback() {
		return uri, nil
	}
	q := u.Query()
	// For the agent too. libpq needs version 16 for the system's roots, and an
	// older one does not connect.
	q.Set("sslmode", "verify-full")
	q.Set("sslrootcert", "system")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// directHost is a host without the mark of the connection pool in front of it.
func directHost(host string) string {
	first, rest, _ := strings.Cut(strings.ToLower(host), ".")
	return strings.TrimSuffix(first, "-pooler") + "." + rest
}

// neonPlatform are databases that belong to the service, so nobody can close
// them. They exist only on the branch's own compute here.
var neonPlatform = []string{"postgres", "template1"}

// sealBranch gives the database on the branch at uri to the login of the copy,
// and closes the other databases of the branch to it. The API made the login, so
// the inherited role may not change it. That is why a second role, which nobody
// can log in to, owns the copy, and the login is a member of it.
func (n neonBranches) sealBranch(ctx context.Context, uri, name, password string) (dbAccess, error) {
	var c *dbConn
	var err error
	for { // the compute starts with the first connection
		if c, err = openConn(ctx, "postgres", uri); err == nil {
			break
		}
		if n.sleep(ctx, n.pause) != nil {
			return dbAccess{}, fmt.Errorf("shadow: the new database branch was not ready in time: %w", err)
		}
	}
	defer c.close()
	const powers = `SELECT 'power' FROM pg_roles WHERE rolname=$1 AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls OR rolreplication)
		UNION ALL SELECT 'member of '||roleid::regrole FROM pg_auth_members WHERE member=(SELECT oid FROM pg_roles WHERE rolname=$1)
		UNION ALL SELECT 'missing' WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname=$1 AND rolcanlogin AND rolinherit)`
	if has, err := c.strings(ctx, powers, name); err != nil {
		return dbAccess{}, err
	} else if len(has) > 0 {
		return dbAccess{}, errors.New("shadow: the branch API made a login with more rights than a copy may have")
	}
	owner := name + "_owner"
	db := "DATABASE " + ident(n.database)
	for _, q := range []string{"CREATE ROLE " + ident(owner) + " NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS", "GRANT " + ident(owner) + " TO CURRENT_USER", "ALTER " + db + " OWNER TO " + ident(owner)} {
		if err := c.exec(ctx, q); err != nil {
			return dbAccess{}, fmt.Errorf("shadow: create role: %w", err)
		}
	}
	if err := c.takeOver(ctx, owner, true); err != nil {
		return dbAccess{}, err
	}
	for _, q := range []string{"ALTER " + db + " CONNECTION LIMIT " + strconv.Itoa(cloneConnections), "GRANT " + ident(owner) + " TO " + ident(name)} {
		if err := c.exec(ctx, q); err != nil {
			return dbAccess{}, fmt.Errorf("shadow: give the copy to its login: %w", err)
		}
	}
	open, err := c.strings(ctx, "SELECT datname::text FROM pg_database WHERE datallowconn")
	if err != nil {
		return dbAccess{}, err
	}
	for _, db := range open { // the next question says whether it worked
		_ = c.exec(ctx, "REVOKE ALL ON DATABASE "+ident(db)+" FROM PUBLIC")
	}
	reachable, err := c.reachable(ctx, name)
	if err != nil {
		return dbAccess{}, err
	}
	for _, db := range reachable {
		if db != n.database && !slices.Contains(neonPlatform, db) {
			return dbAccess{}, fmt.Errorf("shadow: the login of the copy could also open the database %s of the branch", db)
		}
	}
	if err := c.limit(ctx, db); err != nil {
		return dbAccess{}, err
	}
	return n.access(uri, name, password)
}

// access is uri with the login of the copy. How the connection is protected
// stays as checkURI says.
func (n neonBranches) access(uri, name, password string) (dbAccess, error) {
	_, u, cfg, err := parseDSN("the branch's address", uri)
	if err != nil {
		return dbAccess{}, err
	}
	return dbAccess{Driver: "postgres", Database: pgDB{url: u, cfg: cfg}.address(name, password, n.database)}, nil
}

// find returns the branch that Seigo made under this name.
func (n neonBranches) find(ctx context.Context, name string) (*neonBranch, error) {
	if !strings.HasPrefix(name, neonNames) {
		return nil, errors.New("shadow: not the name of a database copy")
	}
	for cursor, page := "", 0; ; page++ {
		var got struct {
			Branches   []neonBranch `json:"branches"`
			Pagination struct {
				Next string `json:"next"`
			} `json:"pagination"`
		}
		q := url.Values{"search": {name}, "limit": {"100"}}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		if err := n.call(ctx, http.MethodGet, "/branches", q, nil, &got); err != nil {
			return nil, err
		}
		for _, b := range got.Branches {
			if b.Name != name {
				continue
			}
			if b.ID == n.parent || b.ParentID != n.parent || b.Default || b.Primary || b.Protected || !neonBranchID.MatchString(b.ID) {
				return nil, errors.New("shadow: the branch with the name of a copy is not one; it is not touched")
			}
			return &b, nil
		}
		if next := got.Pagination.Next; next == "" || next == cursor || len(got.Branches) == 0 {
			return nil, nil
		} else {
			cursor = next
		}
		if page == 100 {
			return nil, errors.New("shadow: the branch API lists branches without end")
		}
	}
}

func (n neonBranches) Inspect(ctx context.Context, name string) (*BranchInfo, error) {
	b, err := n.find(ctx, name)
	if b == nil || err != nil {
		return nil, err
	}
	return &BranchInfo{Name: name, ID: b.ID, State: b.State}, nil
}

func (n neonBranches) Drop(ctx context.Context, name string) error {
	b, err := n.find(ctx, name)
	if b == nil || err != nil {
		return err
	}
	if err := n.remove(ctx, b.ID); !isNeonStatus(err, http.StatusNotFound) {
		return err
	}
	return nil
}

// remove deletes a branch and waits until it is gone. A branch that the API
// does not know is an error.
func (n neonBranches) remove(ctx context.Context, id string) error {
	if err := n.call(ctx, http.MethodDelete, "/branches/"+url.PathEscape(id), nil, nil, nil); err != nil {
		return fmt.Errorf("shadow: remove the database branch: %w", err)
	}
	for { // the API only starts the removal
		if _, err := n.branch(ctx, id); isNeonStatus(err, http.StatusNotFound) {
			return nil
		} else if err != nil {
			return err
		}
		if err := n.sleep(ctx, n.pause); err != nil {
			return fmt.Errorf("shadow: the database branch was not removed in time: %w", err)
		}
	}
}

// undo removes what a failed creation left, also when ctx is over. id is the
// branch if the API named it. If unsure, there may be one that is not listed yet,
// and only a removal ends the doubt.
func (n neonBranches) undo(ctx context.Context, name, id string, unsure bool) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	if !unsure {
		return n.Drop(ctx, name)
	}
	if id != "" {
		if err := n.remove(ctx, id); err != nil {
			return errors.Join(errUnsureCopy, err)
		}
		return nil
	}
	for i := range 3 {
		b, err := n.find(ctx, name)
		if err == nil && b != nil {
			if err = n.remove(ctx, b.ID); err == nil {
				return nil
			}
		}
		if err != nil {
			return errors.Join(errUnsureCopy, err)
		}
		if i < 2 && n.sleep(ctx, 2*n.pause) != nil {
			break
		}
	}
	return errUnsureCopy
}
