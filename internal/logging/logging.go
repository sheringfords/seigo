// Package logging makes the structured logs of Seigo. Every record passes a filter
// that takes secrets out, whatever wrote it: the message, the attributes and errors.
package logging

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/sheringfords/seigo/internal/proof"
)

// Formats are the values of --log-format.
var Formats = []string{"text", "json"}

// ErrFormat: the name of the format is not in Formats.
var ErrFormat = errors.New("the log format must be text or json")

const redacted = "[REDACTED]"

// New returns a logger that writes one record per line to w. secrets are values that
// must never appear, wherever they stand.
func New(w io.Writer, format string, secrets ...string) (*slog.Logger, error) {
	var h slog.Handler
	switch format {
	case "", "text":
		h = slog.NewTextHandler(w, nil)
	case "json":
		h = slog.NewJSONHandler(w, nil)
	default:
		return nil, fmt.Errorf("%w, not %q", ErrFormat, format)
	}
	return slog.New(Redact(h, secrets...)), nil
}

var standard = sync.OnceValue(func() *slog.Logger {
	l, _ := New(os.Stderr, "text") // the format is known
	return l
})

// Or returns l, or a logger to standard error if l is nil. A failure is never lost
// because nobody set a logger.
func Or(l *slog.Logger) *slog.Logger {
	if l == nil {
		return standard()
	}
	return l
}

// Redact returns a handler that takes secrets out before h gets a record.
func Redact(h slog.Handler, secrets ...string) slog.Handler {
	// The longest first: one secret can be the beginning of another.
	secrets = slices.SortedFunc(slices.Values(secrets), func(a, b string) int { return len(b) - len(a) })
	var pairs []string
	for _, s := range secrets {
		if s != "" {
			pairs = append(pairs, s, redacted)
		}
	}
	return redactor{next: h, known: strings.NewReplacer(pairs...)}
}

type redactor struct {
	next  slog.Handler
	known *strings.Replacer
}

func (r redactor) Enabled(ctx context.Context, l slog.Level) bool { return r.next.Enabled(ctx, l) }

func (r redactor) Handle(ctx context.Context, rec slog.Record) error {
	out := slog.NewRecord(rec.Time, rec.Level, r.text(rec.Message), rec.PC)
	rec.Attrs(func(a slog.Attr) bool {
		out.AddAttrs(r.attr(a))
		return true
	})
	return r.next.Handle(ctx, out)
}

func (r redactor) WithAttrs(attrs []slog.Attr) slog.Handler {
	clean := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		clean[i] = r.attr(a)
	}
	return redactor{next: r.next.WithAttrs(clean), known: r.known}
}

func (r redactor) WithGroup(name string) slog.Handler {
	return redactor{next: r.next.WithGroup(name), known: r.known}
}

func (r redactor) attr(a slog.Attr) slog.Attr {
	v := a.Value.Resolve()
	if proof.IsSecretKey(a.Key) {
		return slog.String(a.Key, redacted)
	}
	switch v.Kind() {
	case slog.KindString:
		return slog.String(a.Key, r.text(v.String()))
	case slog.KindGroup:
		var clean []slog.Attr
		for _, member := range v.Group() {
			clean = append(clean, r.attr(member))
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(clean...)}
	case slog.KindAny:
		// As text: a value of any other type can have secrets where nobody looks.
		return slog.String(a.Key, r.text(fmt.Sprint(v.Any())))
	}
	return slog.Attr{Key: a.Key, Value: v} // numbers, times and booleans
}

// userinfoRe is the name and the password in a URL of any scheme, such as a DSN.
var userinfoRe = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.\-]*://)[^\s/@"'<>]+@`)

func (r redactor) text(s string) string {
	s = userinfoRe.ReplaceAllString(r.known.Replace(s), "${1}"+redacted+"@")
	if clean, ok := proof.RedactAny(s).(string); ok {
		s = clean
	}
	return proof.RedactTextSecrets(s)
}

// Lines returns a writer for code that writes its warnings as text. Each Write
// becomes one record.
func Lines(l *slog.Logger) io.Writer { return lines{l} }

type lines struct{ l *slog.Logger }

func (w lines) Write(p []byte) (int, error) {
	text := strings.Trim(strings.Join(strings.Fields(string(p)), " "), "! ")
	if text = strings.TrimPrefix(strings.TrimPrefix(text, "seigo: "), "warning: "); text != "" {
		w.l.Warn(text)
	}
	return len(p), nil
}
