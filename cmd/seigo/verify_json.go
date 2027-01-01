package main

import (
	"encoding/json"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// verification is one run of seigo verify. The checks write to stdout and stderr what a
// person reads, and note the rest here for --json.
type verification struct {
	json    bool
	stdout  io.Writer
	stderr  io.Writer
	kind    string // what the subject is
	subject string // the file or ID
	keys    string // whose keys decided: trusted, bundled, own
	missing []string
	report  any   // a result that is a value already
	cause   error // what stopped the check, if it is not the evidence
}

// shownVerification is what seigo verify --json prints for evidence that holds.
type shownVerification struct {
	OK      bool   `json:"ok"`
	Kind    string `json:"kind"`
	Subject string `json:"subject"`
	// Keys is trusted for a key that the caller gave, own for that of this installation,
	// and bundled if the key came with the file: then nobody knows who signed it.
	Keys   string         `json:"keys,omitempty"`
	Facts  map[string]any `json:"facts,omitempty"`
	Report any            `json:"report,omitempty"`
}

var (
	factLine    = regexp.MustCompile(`(?m)^ +([A-Z][A-Za-z ]*): +(.+)$`)
	errorPrefix = regexp.MustCompile(`^(?:error|[A-Z][A-Z ]+): `)
)

// facts reads the lines "Name: value" of a check.
func facts(text string) map[string]any {
	out := map[string]any{}
	for _, m := range factLine.FindAllStringSubmatch(text, -1) {
		name := strings.ToLower(strings.ReplaceAll(m[1], " ", "_"))
		if n, err := strconv.ParseInt(m[2], 10, 64); err == nil {
			out[name] = n
		} else {
			out[name] = m[2]
		}
	}
	return out
}

// oneLine keeps a text from a file on its line. With a line break in it, it could add
// facts of its own.
func oneLine(s string) string {
	if strings.ContainsFunc(s, unicode.IsControl) {
		return strconv.Quote(s)
	}
	return s
}

// reasonIn is the first line of text that is no warning.
func reasonIn(text string) string {
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "warning:") {
			return errorPrefix.ReplaceAllString(line, "")
		}
	}
	return ""
}

// verified prints the result of a check with exit code code as JSON.
func (a *reply) verified(v *verification, code int, out []byte, errs string) int {
	if v.report == nil && json.Valid(out) {
		v.report = json.RawMessage(out)
	}
	if code == 0 {
		shown := shownVerification{OK: true, Kind: v.kind, Subject: v.subject, Keys: v.keys, Report: v.report}
		if v.report == nil {
			shown.Facts = facts(string(out))
		}
		if v.kind == kindProbePack {
			shown.Keys = "" // it has no signature
		}
		a.print(shown)
		return 0
	}
	p := problem{Code: codeNotVerified, Error: reasonIn(errs), ExitCode: code, Missing: v.missing, Report: v.report}
	switch {
	case len(v.missing) > 0:
		p.Code, p.NextAction = codeMissing, a.help()
		if v.missing[0] == "--key" {
			p.NextAction = &nextAction{By: byPerson, Why: "The operator hands over the signing.pub of the server, by another way than the file."}
		} else {
			p.Error = "seigo verify needs " + strings.Join(v.missing, " and ")
		}
	case v.cause != nil:
		p = problemOf(v.cause, v.subject)
	case code == exitUsage:
		p.Code, p.NextAction = codeUsage, a.help()
	case code == exitUntrusted:
		p.Code = codeNotTrusted
		p.NextAction = &nextAction{By: byPerson, Why: "No given key signed this. The operator says which key is theirs."}
	}
	return a.fail(p)
}
