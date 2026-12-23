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
type statement struct{ text, deletes string }

// splitSQL splits src into statements and checks each one.
func splitSQL(dialect, src string) ([]statement, error) {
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
		if err := checkStatement(dialect, words); err != nil {
			return err
		}
		stmts = append(stmts, statement{strings.TrimSpace(src[start:at]), deletedTable(words)})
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
		case c == '.':
			words = append(words, ".")
			i++
		default:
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
		// REPLACE deletes rows without a DELETE that could be counted.
		if dialect == "sqlite" && i > 0 && strings.EqualFold(w, "REPLACE") &&
			(strings.EqualFold(words[i-1], "OR") || strings.EqualFold(words[i-1], "CONFLICT")) {
			return fmt.Errorf("%w: REPLACE conflict handling; use ON CONFLICT DO UPDATE", ErrForbiddenSQL)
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
