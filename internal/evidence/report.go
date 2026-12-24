package evidence

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Formats are the reports that Summarize reads.
var Formats = []string{"junit", "sarif", "go-test-json"}

// Summarize counts cases and failures in an engine's report. A report that is
// cut off, or that says it failed as a whole, never counts as clean.
//
//   - junit: XML of pytest (with Hypothesis), Jest, Maven and most runners;
//   - sarif: static analyzers; failOn is the lowest level that fails: error,
//     warning or note;
//   - go-test-json: go test -json, with or without -fuzz.
func Summarize(format string, raw []byte, failOn string) (cases, failures int64, err error) {
	switch format {
	case "junit":
		return junit(raw)
	case "sarif":
		return sarif(raw, failOn)
	case "go-test-json":
		return goTest(raw)
	}
	return 0, 0, fmt.Errorf("evidence: unknown report format %q (want %s)", format, strings.Join(Formats, ", "))
}

func junit(raw []byte) (cases, failures int64, err error) {
	d := xml.NewDecoder(bytes.NewReader(raw))
	inCase, bad, skipped, suites := false, false, false, false
	var claimed int64 // failures that a suite states
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, 0, fmt.Errorf("evidence: junit: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "testsuite", "testsuites":
				suites = true
				var n int64
				for _, a := range t.Attr {
					if a.Name.Local == "failures" || a.Name.Local == "errors" {
						var v int64
						if _, err := fmt.Sscan(a.Value, &v); err != nil || v < 0 {
							return 0, 0, fmt.Errorf("evidence: junit: %s=%q", a.Name.Local, a.Value)
						}
						n += v
					}
				}
				claimed = max(claimed, n)
			case "testcase":
				inCase, bad, skipped = true, false, false
			case "failure", "error":
				if inCase {
					bad = true
				} else {
					failures++ // of a suite, outside any case
				}
			case "skipped":
				skipped = true
			}
		case xml.EndElement:
			if t.Name.Local == "testcase" {
				inCase = false
				if bad {
					failures++
				}
				if bad || !skipped {
					cases++
				}
			}
		}
	}
	if !suites {
		return 0, 0, errors.New("evidence: junit: no test suite")
	}
	return cases, max(failures, claimed), nil
}

func sarif(raw []byte, failOn string) (cases, failures int64, err error) {
	rank := map[string]int{"none": 0, "note": 1, "warning": 2, "error": 3}
	if failOn == "" {
		failOn = "error"
	}
	if rank[failOn] == 0 {
		return 0, 0, errors.New("evidence: sarif: fail-on must be error, warning or note")
	}
	type component struct {
		Rules []struct {
			ID      string `json:"id"`
			Default struct {
				Level string `json:"level"`
			} `json:"defaultConfiguration"`
		} `json:"rules"`
	}
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver     component   `json:"driver"`
				Extensions []component `json:"extensions"`
			} `json:"tool"`
			Invocations []struct {
				Successful *bool `json:"executionSuccessful"`
			} `json:"invocations"`
			Results []struct {
				RuleID       string              `json:"ruleId"`
				Rule         struct{ ID string } `json:"rule"`
				Kind         string              `json:"kind"`
				Level        string              `json:"level"`
				Suppressions []json.RawMessage   `json:"suppressions"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &log); err != nil {
		return 0, 0, fmt.Errorf("evidence: sarif: %w", err)
	}
	if !strings.HasPrefix(log.Version, "2.") || len(log.Runs) == 0 {
		return 0, 0, errors.New("evidence: sarif: not a SARIF 2 log with a run")
	}
	for _, r := range log.Runs {
		levels := map[string]string{}
		for _, c := range append(r.Tool.Extensions, r.Tool.Driver) {
			for _, rule := range c.Rules {
				levels[rule.ID] = rule.Default.Level
				cases++
			}
		}
		if len(levels) == 0 {
			cases++ // the analyzer ran, and lists no rules
		}
		for _, inv := range r.Invocations {
			if inv.Successful != nil && !*inv.Successful {
				failures++
			}
		}
		for _, res := range r.Results {
			level := res.Level
			if id := res.RuleID + res.Rule.ID; level == "" && (res.Kind == "" || res.Kind == "fail") {
				if level = levels[id]; level == "" {
					level = "warning" // SARIF 2.1.0 §3.27.10
				}
			}
			known, ok := rank[level]
			if level == "" {
				known, ok = 0, true // a result that reports no problem
			}
			if !ok || known >= rank[failOn] && len(res.Suppressions) == 0 {
				failures++
			}
		}
	}
	return cases, failures, nil
}

func goTest(raw []byte) (cases, failures int64, err error) {
	type event struct{ Action, Package, Test string }
	open := map[string]bool{} // packages without a final result
	failed := map[string]bool{}
	d := json.NewDecoder(bytes.NewReader(raw))
	for {
		var e event
		if err := d.Decode(&e); err == io.EOF {
			break
		} else if err != nil {
			return 0, 0, fmt.Errorf("evidence: go test: %w", err)
		}
		if e.Package == "" {
			if strings.HasSuffix(e.Action, "fail") {
				failures++
			}
			continue
		}
		if _, seen := open[e.Package]; !seen {
			open[e.Package] = true
		}
		final := e.Action == "pass" || e.Action == "fail" || e.Action == "skip"
		switch {
		case final && e.Test == "":
			open[e.Package] = false
			if e.Action == "fail" && !failed[e.Package] {
				failures++ // a build failure or a crash, which no test reports
			}
		case final && e.Action != "skip":
			cases++
			if e.Action == "fail" {
				failures++
				failed[e.Package] = true
			}
		}
	}
	if len(open) == 0 {
		return 0, 0, errors.New("evidence: go test: no package")
	}
	for pkg, unfinished := range open {
		if unfinished {
			return 0, 0, fmt.Errorf("evidence: go test: the report ends before the result of %s", pkg)
		}
	}
	return cases, failures, nil
}
