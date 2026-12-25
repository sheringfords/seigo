package shadow

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Promotion runs SQL written by an agent with production credentials, inside
// one transaction that must end only when Seigo ends it. So statements are
// split here and only data changes and plain schema objects are accepted;
// anything that could leave the transaction, change roles or run code is not.

// ErrForbiddenSQL means a change contains SQL that Shadow Production refuses.
var ErrForbiddenSQL = errors.New("shadow: SQL not allowed in a shadow change")

const maxChangeBytes = 1 << 20

// markerTable records in the production database which sessions were applied,
// in the same transaction as their changes.
const markerTable = "seigo_shadow_promotions"

var allowedDDL = map[string][]string{
	"sqlite":   {"TABLE", "INDEX", "VIEW"},
	"postgres": {"TABLE", "INDEX", "VIEW", "SEQUENCE", "TYPE"},
}

// environmentWords let SQL behave differently in the shadow and in production,
// reach outside the database, or run SQL held in a string. The list is a
// tripwire, not a proof of equal behaviour.
var environmentWords = regexp.MustCompile(`(?i)^(current_user|has_\w+_privilege|\w+_to_xml\w*|ts_stat|ts_rewrite|session_user|current_role|current_database|current_catalog|current_setting|set_config|inet_server_addr|inet_server_port|pg_\w+|dblink\w*|lo_\w+|pragma_\w+|load_extension|sqlite_\w+)$`)

// statement is one checked statement. deletes names the table of a DELETE.
// words are its tokens without comments: a string starts with ', a quoted name
// with ".
type statement struct {
	text, deletes string
	words         []string
}

// splitSQL splits src into statements and checks each one.
func splitSQL(dialect, src string) ([]statement, error) {
	return scanSQL(dialect, src, checkStatement)
}

func scanSQL(dialect, src string, check func(dialect string, words []string) error) ([]statement, error) {
	if len(src) > maxChangeBytes {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrForbiddenSQL, maxChangeBytes)
	}
	if strings.ContainsRune(src, 0) {
		return nil, fmt.Errorf("%w: NUL byte", ErrForbiddenSQL)
	}
	var stmts []statement
	var words []string
	start, i := 0, 0
	end := func(at int) error {
		if len(words) == 0 { // only space and comments
			return nil
		}
		if err := check(dialect, words); err != nil {
			return err
		}
		stmts = append(stmts, statement{strings.TrimSpace(src[start:at]), deletedTable(words), words})
		words = nil
		return nil
	}
	quoted := func(closing byte) (string, error) { // src[i] is the opening quote
		for j := i + 1; j < len(src); j++ {
			if src[j] != closing {
				continue
			}
			if closing != ']' && j+1 < len(src) && src[j+1] == closing {
				j++
				continue
			}
			s := src[i+1 : j]
			i = j + 1
			return s, nil
		}
		return "", fmt.Errorf("%w: unterminated quote", ErrForbiddenSQL)
	}
	for i < len(src) {
		c := src[i]
		switch {
		case c == ';':
			if err := end(i); err != nil {
				return nil, err
			}
			i++
			start = i
		case strings.HasPrefix(src[i:], "--"):
			// Both databases end this comment at \n; PostgreSQL also at \r.
			n := strings.IndexAny(src[i:], "\n\r")
			if n < 0 {
				n = len(src) - i
			} else if src[i+n] == '\r' && !strings.HasPrefix(src[i+n:], "\r\n") {
				return nil, fmt.Errorf("%w: bare carriage return in a comment", ErrForbiddenSQL)
			}
			i += n
		case strings.HasPrefix(src[i:], "/*"):
			n := strings.Index(src[i+2:], "*/")
			if n < 0 || strings.Contains(src[i+2:i+2+n], "/*") { // nesting differs by database
				return nil, fmt.Errorf("%w: unterminated or nested comment", ErrForbiddenSQL)
			}
			i += n + 4
		case c == '\'':
			s, err := quoted(c)
			if err != nil {
				return nil, err
			}
			if dialect == "postgres" && strings.Contains(s, `\`) { // E'' strings
				return nil, fmt.Errorf("%w: backslash in a string", ErrForbiddenSQL)
			}
			words = append(words, "'"+s)
		case c == '"' || dialect == "sqlite" && (c == '`' || c == '['):
			closing := c
			if c == '[' {
				closing = ']'
			}
			s, err := quoted(closing)
			if err != nil {
				return nil, err
			}
			words = append(words, `"`+s)
		case c == '$' && dialect == "postgres":
			return nil, fmt.Errorf("%w: dollar quoting or parameter", ErrForbiddenSQL)
		case isWord(c):
			j := i
			for j < len(src) && (isWord(src[j]) || src[j] == '$') {
				j++
			}
			w := src[i:j]
			if dialect == "postgres" {
				if next := src[j:]; strings.EqualFold(w, "u") && (strings.HasPrefix(next, `&"`) || strings.HasPrefix(next, "&'")) {
					return nil, fmt.Errorf("%w: Unicode escape", ErrForbiddenSQL) // spells any name
				}
				if strings.EqualFold(w, "user") { // unquoted, it means current_user
					return nil, fmt.Errorf("%w: %q", ErrForbiddenSQL, w)
				}
			}
			words = append(words, w)
			i = j
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v':
			i++
		default: // punctuation, so that neighbours in words are neighbours in src
			words = append(words, src[i:i+1])
			i++
		}
	}
	if err := end(len(src)); err != nil {
		return nil, err
	}
	return stmts, nil
}

func isWord(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

func checkStatement(dialect string, words []string) error {
	for i, w := range words {
		name := strings.TrimPrefix(w, `"`)
		// SQLite also accepts a string where it expects a table name.
		if strings.Contains(strings.ToLower(name), "seigo_shadow") || environmentWords.MatchString(name) {
			return fmt.Errorf("%w: %q", ErrForbiddenSQL, name)
		}
		if shadowIDPattern.MatchString(w) {
			return fmt.Errorf("%w: %w", ErrForbiddenSQL, errPlaceholder)
		}
		// REPLACE deletes rows without a DELETE that could be counted.
		if dialect == "sqlite" && i > 0 && strings.EqualFold(w, "REPLACE") &&
			(strings.EqualFold(words[i-1], "OR") || strings.EqualFold(words[i-1], "CONFLICT")) {
			return fmt.Errorf("%w: REPLACE conflict handling; use ON CONFLICT DO UPDATE", ErrForbiddenSQL)
		}
	}
	if dialect == "postgres" {
		if err := checkRoutines(words); err != nil {
			return err
		}
	}
	verb := strings.ToUpper(words[0])
	switch verb {
	case "INSERT", "UPDATE", "DELETE":
		return nil
	case "CREATE", "ALTER", "DROP":
		if len(words) > 1 {
			object := strings.ToUpper(words[1])
			if verb == "CREATE" && object == "UNIQUE" && len(words) > 2 {
				object = strings.ToUpper(words[2])
			}
			if slices.Contains(allowedDDL[dialect], object) {
				return nil
			}
		}
	}
	return fmt.Errorf("%w: only INSERT, UPDATE, DELETE and CREATE, ALTER or DROP of %s (found %s)",
		ErrForbiddenSQL, strings.Join(allowedDDL[dialect], ", "), strings.Join(words[:min(2, len(words))], " "))
}

func wordSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

// beforeParen lists the names that may stand before "(" in PostgreSQL: words
// of the grammar, types with a length, and built-in functions that only
// compute a value.
var beforeParen = wordSet(`
	all and any array as between by case check conflict default distinct do else end enum except exclude exists filter from
	group having ilike in include insert intersect into is join key lateral like limit not nothing nulls offset on only or
	over overlaps partition primary range recursive references returning row rows select set similar some then to union
	unique using values when where window with within list hash collate escape
	bit char character decimal float interval numeric time timestamp timestamptz varbit varchar varying
	abs age array_agg array_append array_cat array_length array_position array_remove array_to_string avg bool_and bool_or
	btrim cardinality cast ceil ceiling char_length character_length coalesce concat concat_ws count date_part date_trunc
	decode dense_rank div encode exp extract first_value floor format gen_random_uuid generate_series greatest initcap
	json_agg json_build_array json_build_object jsonb_agg jsonb_build_array jsonb_build_object jsonb_set lag last_value
	lead least left length ln lower lpad ltrim make_date max md5 min mod now ntile nullif octet_length overlay
	position power rank regexp_replace repeat replace reverse right round row_number rpad rtrim sha256 sign
	split_part sqrt string_agg string_to_array strpos substr substring sum to_char to_date to_number to_timestamp
	translate trim trunc unnest upper`)

var indexMethods = wordSet("btree hash gin gist brin spgist")

// checkRoutines refuses a call of any function that beforeParen does not
// name, above all one defined in the database: with production's rights it
// could do anything. nextval and setval are not listed because a rollback does
// not undo them. Triggers, defaults, views, operators and casts can still
// run such code; they are part of the schema digest instead.
func checkRoutines(words []string) error {
	for i := 1; i < len(words); i++ {
		if words[i] != "(" {
			continue
		}
		name, start := words[i-1], i-1
		if !isWord(name[0]) && name[0] != '"' {
			continue // an operator, a comma or another parenthesis
		}
		for start >= 2 && words[start-1] == "." { // schema.name
			start -= 2
		}
		prev := func(n int) string {
			if start-n < 0 {
				return ""
			}
			return strings.ToUpper(words[start-n])
		}
		lower := strings.ToLower(name)
		switch {
		case start == i-1 && (name[0] >= '0' && name[0] <= '9' || beforeParen[lower]):
		case prev(1) == "USING" && indexMethods[lower]:
		// A new or named relation, followed by its columns.
		case prev(1) == "INTO", prev(1) == "TABLE", prev(1) == "VIEW", prev(1) == "REFERENCES", prev(1) == "AS",
			prev(1) == "WITH", prev(1) == "RECURSIVE", prev(1) == "EXISTS" && prev(2) == "NOT" && prev(3) == "IF",
			prev(1) == "ON" && indexTable(words) == start:
		default:
			return fmt.Errorf("%w: call of %s(); only common built-in functions are allowed", ErrForbiddenSQL, strings.TrimPrefix(name, `"`))
		}
	}
	return nil
}

// indexTable returns where CREATE INDEX names its table, or -1.
func indexTable(words []string) int {
	isWord := func(i int, w string) bool { return i < len(words) && strings.EqualFold(words[i], w) }
	if !isWord(0, "CREATE") || !isWord(1, "INDEX") && !(isWord(1, "UNIQUE") && isWord(2, "INDEX")) {
		return -1
	}
	at := slices.IndexFunc(words, func(w string) bool { return strings.EqualFold(w, "ON") }) + 1
	if at == 0 {
		return -1
	}
	if isWord(at, "ONLY") {
		at++
	}
	return at
}

// deletedTable returns the [schema.]table that a DELETE statement names.
func deletedTable(words []string) string {
	if !strings.EqualFold(words[0], "DELETE") {
		return ""
	}
	rest := words[1:]
	for len(rest) > 0 && (strings.EqualFold(rest[0], "FROM") || strings.EqualFold(rest[0], "ONLY")) {
		rest = rest[1:]
	}
	if len(rest) == 0 {
		return "?"
	}
	name := strings.TrimLeft(rest[0], `"'`)
	if len(rest) > 2 && rest[1] == "." {
		name += "." + strings.TrimLeft(rest[2], `"'`)
	}
	return name
}

// sameTable compares a configured table name with a name from the database or
// from a statement. PostgreSQL's default schema may be left out.
func sameTable(a, b string) bool {
	norm := func(s string) string {
		return strings.TrimPrefix(strings.ToLower(strings.ReplaceAll(s, `"`, "")), "public.")
	}
	return norm(a) == norm(b)
}
