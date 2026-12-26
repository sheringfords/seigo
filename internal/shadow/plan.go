package shadow

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// The statements of a change set run in two phases. Almost all run in one
// transaction. PostgreSQL refuses to build or drop an index CONCURRENTLY in a
// transaction, and without that word an index build stops all writes to its
// table, so such statements run after the commit, one by one. They take no part
// in the rollback. That is safe because none of them can lose or change a row:
// what a stop leaves behind is found in the catalog, and is finished or repeated.

// step is one statement with where it came from.
type step struct {
	statement
	change string
	n      int // counted from 1 in its change
}

func (s step) wrap(err error) error {
	return fmt.Errorf("%s: statement %d: %w", s.change, s.n, err)
}

type dbPlan struct{ tx, online []step }

// planChanges checks and splits every change.
func planChanges(dialect string, changes []Change) (*dbPlan, error) {
	p := &dbPlan{}
	seen := map[string]bool{}
	for _, ch := range changes {
		stmts, err := splitSQL(dialect, ch.SQL)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", ch.Name, err)
		}
		for i, stmt := range stmts {
			s := step{stmt, ch.Name, i + 1}
			index, online, err := onlineIndex(dialect, stmt.words)
			if err != nil {
				return nil, s.wrap(err)
			}
			if !online {
				if len(p.online) > 0 {
					return nil, s.wrap(fmt.Errorf("%w: only CONCURRENTLY statements may follow the first one; promote the others in a session of their own", ErrForbiddenSQL))
				}
				p.tx = append(p.tx, s)
				continue
			}
			if seen[index] {
				return nil, s.wrap(fmt.Errorf("%w: index %s occurs twice; give the new index another name", ErrForbiddenSQL, index))
			}
			seen[index] = true
			p.online = append(p.online, s)
		}
	}
	return p, nil
}

// onlineIndex recognizes the two statements of the second phase and returns
// the index as they name it.
func onlineIndex(dialect string, words []string) (index string, online bool, err error) {
	if dialect != "postgres" || !slices.ContainsFunc(words, func(w string) bool { return strings.EqualFold(w, "CONCURRENTLY") }) {
		return "", false, nil
	}
	rest := words
	take := func(want ...string) bool {
		if len(rest) < len(want) {
			return false
		}
		for i, w := range want {
			if !strings.EqualFold(rest[i], w) {
				return false
			}
		}
		rest = rest[len(want):]
		return true
	}
	other := fmt.Errorf("%w: CONCURRENTLY is allowed only in CREATE [UNIQUE] INDEX CONCURRENTLY [IF NOT EXISTS] name ON ... and DROP INDEX CONCURRENTLY [IF EXISTS] name", ErrForbiddenSQL)
	create := take("CREATE", "INDEX", "CONCURRENTLY") || take("CREATE", "UNIQUE", "INDEX", "CONCURRENTLY")
	if create {
		take("IF", "NOT", "EXISTS")
	} else if take("DROP", "INDEX", "CONCURRENTLY") {
		take("IF", "EXISTS")
	} else {
		return "", false, other
	}
	name := func() bool {
		if len(rest) == 0 || !isWord(rest[0][0]) && rest[0][0] != '"' {
			return false
		}
		w := strings.TrimPrefix(rest[0], `"`)
		if w == rest[0] {
			w = strings.ToLower(w) // PostgreSQL folds a bare name
		}
		index, rest = index+w, rest[1:]
		return true
	}
	if create && take("ON") || !name() { // an index without a name cannot be found again
		return "", false, other
	}
	if !create && take(".") {
		index += "."
		if !name() {
			return "", false, other
		}
	}
	if create && !take("ON") || !create && len(rest) > 0 {
		return "", false, other
	}
	return index, true, nil
}

// effects is what statements say about themselves, for the losses that the
// state of the database before and after does not show.
type effects struct {
	deleted map[string]int64 // rows that DELETE removed, by table
	// dropped lists the columns that DROP COLUMN removed from SQLite tables,
	// which give a column no identity. PostgreSQL's catalog tells them apart.
	dropped [][2]string
	// rebuilt are the SQLite tables that were dropped or renamed, so that a
	// table of the same name afterwards may hold a copy with values missing.
	rebuilt []string
}

// sqliteEffects follows tables through CREATE, RENAME and DROP. A table that
// these statements created holds nothing of production's.
func (e *effects) sqliteEffects(steps []step) {
	created := map[string]bool{}
	first := map[string]string{} // the name in production of a renamed table
	origin := func(table string) string {
		if o, ok := first[table]; ok {
			return o
		}
		return table
	}
	for _, s := range steps {
		w := s.words
		up := func(i int) string {
			if i < len(w) {
				return strings.ToUpper(w[i])
			}
			return ""
		}
		if up(1) != "TABLE" {
			continue
		}
		i, maybe := 2, false
		if up(i) == "IF" { // IF [NOT] EXISTS
			maybe = true
			for i < len(w) && up(i) != "EXISTS" {
				i++
			}
			i++
		}
		name := func(i int) string {
			if i < len(w) {
				return strings.ToLower(strings.TrimLeft(w[i], `"'`))
			}
			return ""
		}
		if i+2 < len(w) && w[i+1] == "." { // main.t
			i += 2
		}
		table := name(i)
		switch up(0) {
		case "CREATE":
			created[table] = !maybe // with IF NOT EXISTS it may be an old one
		case "DROP":
			if !created[table] {
				e.rebuilt = append(e.rebuilt, origin(table))
			}
			delete(created, table)
			delete(first, table)
		case "ALTER":
			switch {
			case up(i+1) == "RENAME" && up(i+2) == "TO":
				if !created[table] {
					e.rebuilt = append(e.rebuilt, origin(table))
				}
				created[name(i+3)], first[name(i+3)] = created[table], origin(table)
				delete(created, table)
				delete(first, table)
			case up(i+1) == "DROP" && !created[table]:
				c := i + 2
				if up(c) == "COLUMN" && c+1 < len(w) {
					c++
				}
				e.dropped = append(e.dropped, [2]string{origin(table), strings.TrimLeft(w[min(c, len(w)-1)], `"'`)})
			}
		}
	}
}

// OnlineIndex is one index statement of the second phase, as its effect on the
// shadow showed. Promotion compares the index in production with it.
type OnlineIndex struct {
	Drop       bool   `json:"drop,omitempty"`
	Index      string `json:"index"`      // the full name
	Definition string `json:"definition"` // of the index that is built or dropped
}

type indexState struct {
	definition string
	valid      bool
	building   bool // some connection builds it at this moment
}

// indexes reads every index of the user's schemas, by full name.
func (c *dbConn) indexes(ctx context.Context) (out map[string]indexState, err error) {
	if err := c.begin(ctx); err != nil {
		return nil, err
	}
	defer c.rollback()
	restorePath, err := c.qualifiedNames(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := c.conn.QueryContext(ctx, `SELECT i.indexrelid::regclass::text, pg_get_indexdef(i.indexrelid), i.indisvalid AND i.indisready, EXISTS (SELECT 1 FROM pg_stat_progress_create_index p WHERE p.index_relid=i.indexrelid) FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid WHERE `+pgUserRelation)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out = map[string]indexState{}
	for rows.Next() {
		var name string
		var s indexState
		if err := rows.Scan(&name, &s.definition, &s.valid, &s.building); err != nil {
			return nil, err
		}
		out[name] = s
	}
	return out, errors.Join(rows.Err(), rows.Close(), restorePath())
}

// runOnline runs one statement of the second phase. It waits for older
// transactions, but nobody waits for it, so it has no time limit of its own.
func (c *dbConn) runOnline(ctx context.Context, sql string) error {
	if err := c.exec(ctx, "SET lock_timeout=0; SET statement_timeout=0"); err != nil {
		return err
	}
	_, err := c.execOne(ctx, sql)
	return err
}

// rehearseOnline runs the second phase on the shadow and learns which index
// each statement builds or drops.
func (c *dbConn) rehearseOnline(ctx context.Context, steps []step) ([]OnlineIndex, error) {
	var out []OnlineIndex
	before, err := c.indexes(ctx)
	if err != nil {
		return nil, err
	}
	for _, s := range steps {
		if err := c.runOnline(ctx, s.text); err != nil {
			return nil, s.wrap(err)
		}
		after, err := c.indexes(ctx)
		if err != nil {
			return nil, err
		}
		var found []OnlineIndex
		for name, i := range after {
			if before[name] != i {
				found = append(found, OnlineIndex{Index: name, Definition: i.definition})
			}
		}
		for name, i := range before {
			if _, ok := after[name]; !ok {
				found = append(found, OnlineIndex{Drop: true, Index: name, Definition: i.definition})
			}
		}
		if len(found) != 1 {
			return nil, s.wrap(errors.New("the statement changes no index; leave it out"))
		}
		out, before = append(out, found[0]), after
	}
	return out, nil
}

// onlinePending returns the places in want that production lacks. An index of
// the same name with another definition is an error: it is not this change's.
func onlinePending(have map[string]indexState, want []OnlineIndex) (pending []int, err error) {
	for i, w := range want {
		now, ok := have[w.Index]
		switch {
		case ok && now.definition != w.Definition:
			return nil, fmt.Errorf("production has another index %s than the shadow", w.Index)
		case ok && now.building: // by hand, or by an attempt that lost its server
			return nil, fmt.Errorf("%w: index %s is being built right now; promote again when it is done", ErrIncomplete, w.Index)
		case ok == w.Drop || ok && !now.valid:
			pending = append(pending, i)
		}
	}
	return pending, nil
}

// promoteOnline brings production's indexes to what the witness says. It can
// be repeated: only what is missing runs.
func (c *dbConn) promoteOnline(ctx context.Context, steps []step, want []OnlineIndex) error {
	if len(steps) != len(want) {
		return fmt.Errorf("%w: it covers another number of index statements", ErrWitness)
	}
	for i, s := range steps {
		have, err := c.indexes(ctx)
		if err != nil {
			return err
		}
		pending, err := onlinePending(have, want)
		if err != nil {
			return err
		}
		if !slices.Contains(pending, i) {
			continue
		}
		if now, ok := have[want[i].Index]; ok && !want[i].Drop && !now.valid {
			// An earlier build stopped half way. The index serves no query.
			if err := c.runOnline(ctx, "DROP INDEX CONCURRENTLY "+want[i].Index); err != nil {
				return s.wrap(err)
			}
		}
		if err := c.runOnline(ctx, s.text); err != nil {
			return s.wrap(err)
		}
		if have, err = c.indexes(ctx); err != nil {
			return err
		}
		if pending, err = onlinePending(have, want); err != nil {
			return err
		}
		if slices.Contains(pending, i) {
			return s.wrap(errors.New("the statement did not have the same effect as in the shadow"))
		}
	}
	return nil
}
