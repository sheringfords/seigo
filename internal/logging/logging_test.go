package logging

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

type hidden struct{ value string }

func (h hidden) LogValue() slog.Value { return slog.StringValue("Bearer " + h.value) }

func TestNoSecretReachesTheLog(t *testing.T) {
	const secret = "s3cr3t-value"
	write := map[string]func(*slog.Logger){
		"message":             func(l *slog.Logger) { l.Info("sent Authorization: Bearer " + secret) },
		"known value":         func(l *slog.Logger) { l.Info("the value is known-" + secret + " here") },
		"attribute name":      func(l *slog.Logger) { l.Info("m", "operator_token", secret) },
		"number with a name":  func(l *slog.Logger) { l.Info("m", "password", []byte(secret)) },
		"url query":           func(l *slog.Logger) { l.Info("m", "url", "https://x.test/a?api_key="+secret) },
		"dsn":                 func(l *slog.Logger) { l.Info("m", "error", errors.New("dial postgres://seigo:"+secret+"@db:5999/x")) },
		"wrapped error":       func(l *slog.Logger) { l.Error("m", "error", fmt.Errorf("a: %w", errors.New("Bearer "+secret))) },
		"json text":           func(l *slog.Logger) { l.Info("m", "body", `{"password":"`+secret+`"}`) },
		"group":               func(l *slog.Logger) { l.Info("m", slog.Group("g", "secret", secret)) },
		"attribute of logger": func(l *slog.Logger) { l.With("cookie", secret).Info("m") },
		"group of logger":     func(l *slog.Logger) { l.WithGroup("g").Info("m", "dsn", secret) },
		"log valuer":          func(l *slog.Logger) { l.Info("m", "who", hidden{secret}) },
		"text writer":         func(l *slog.Logger) { fmt.Fprintf(Lines(l), "seigo: Bearer %s\n", secret) },
	}
	for _, format := range Formats {
		for name, do := range write {
			var out bytes.Buffer
			l, err := New(&out, format, "known-", "known-"+secret, "")
			if err != nil {
				t.Fatal(err)
			}
			do(l)
			if s := out.String(); strings.Contains(s, secret) || !strings.Contains(s, "REDACTED") {
				t.Errorf("%s, %s: %s", format, name, s)
			}
		}
	}
}

func TestRecords(t *testing.T) {
	var out bytes.Buffer
	l, err := New(&out, "json")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(Lines(l), "\n!!!!\nWARNING: one\ntwo\n!!!!\n")
	fmt.Fprint(Lines(l), "\n")
	l.Info("gate", "run_id", "run_1", "attempts", 2)
	records := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(records) != 2 {
		t.Fatalf("%d records: %s", len(records), out.String())
	}
	var warning, info map[string]any
	if err := errors.Join(json.Unmarshal([]byte(records[0]), &warning), json.Unmarshal([]byte(records[1]), &info)); err != nil {
		t.Fatal(err)
	}
	if warning["level"] != "WARN" || warning["msg"] != "WARNING: one two" {
		t.Errorf("%v", warning)
	}
	if info["level"] != "INFO" || info["run_id"] != "run_1" || info["attempts"] != 2.0 {
		t.Errorf("%v", info)
	}
	if _, err := New(&out, "xml"); !errors.Is(err, ErrFormat) {
		t.Errorf("xml: %v", err)
	}
	if Or(nil) == nil || Or(l) != l {
		t.Error("Or loses the logger")
	}
}
