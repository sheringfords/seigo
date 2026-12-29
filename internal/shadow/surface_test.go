package shadow

import (
	"context"
	"errors"
	"go/parser"
	"go/token"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
)

// scripted is a surface that does what a test says.
type scripted struct {
	Surface
	checked *Checked
	apply   func(Candidate) error
	stored  *bool
}

func (s scripted) Verify(context.Context, *Copy, []Change) (*Checked, error) { return s.checked, nil }
func (s scripted) Promote(context.Context, string) (SurfacePromotion, error) { return s, nil }
func (s scripted) Applied(context.Context, string) (bool, error)             { return *s.stored, nil }
func (s scripted) Apply(_ context.Context, c Candidate) error                { return s.apply(c) }
func (s scripted) Close()                                                    {}

// A surface is not taken at its word where a wrong word would cost the binding
// between the witness and production.
func TestSurfaceIsNotBelieved(t *testing.T) {
	refuse := errors.New("drift")
	for name, c := range map[string]struct {
		apply func(c Candidate, stored *bool) error
		check error
		want  error
	}{
		"correct": {apply: func(c Candidate, stored *bool) error {
			err := c.Check("a", "b")
			*stored = err == nil
			return err
		}},
		"refused": {check: refuse, want: refuse, apply: func(c Candidate, _ *bool) error { return c.Check("a", "b") }},
		"does not compare": {want: ErrIncomplete, apply: func(_ Candidate, stored *bool) error {
			*stored = true
			return nil
		}},
		"ignores the comparison": {check: refuse, want: ErrIncomplete, apply: func(c Candidate, stored *bool) error {
			_ = c.Check("a", "b")
			*stored = true
			return nil
		}},
		"keeps no record": {want: ErrIncomplete, apply: func(c Candidate, _ *bool) error { return c.Check("a", "b") }},
	} {
		stored := false
		sf := registered{Surface: scripted{stored: &stored, apply: func(cand Candidate) error { return c.apply(cand, &stored) }}, name: "x"}
		p, err := sf.Promote(t.Context(), "s")
		if err != nil {
			t.Fatal(err)
		}
		err = p.Apply(t.Context(), Candidate{Session: "s", ChangesDigest: "d", Check: func(string, string) error { return c.check }})
		if !errors.Is(err, c.want) || c.want == nil && err != nil {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	for name, c := range map[string]struct {
		checked *Checked
		ok      bool
	}{
		"complete": {&Checked{Before: "a", After: "b", Content: "c"}, true}, "failed": {&Checked{Failures: []string{"no"}}, true},
		"nothing": {nil, false}, "no state before": {&Checked{After: "b", Content: "c"}, false},
		"no state after": {&Checked{Before: "a", Content: "c"}, false}, "no content": {&Checked{Before: "a", After: "b"}, false},
	} {
		if _, err := (registered{Surface: scripted{checked: c.checked}, name: "x"}).Verify(t.Context(), &Copy{}, nil); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestUnknownSurface(t *testing.T) {
	app := config.ShadowApp{Database: &config.ShadowDatabase{Driver: config.DriverSurface, Surface: "missing"}}
	if err := CheckSurfaces(&config.ShadowConfig{Apps: map[string]config.ShadowApp{"a": app}}); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Errorf("got %v", err)
	}
	if _, err := (&Manager{}).surface(app, nil); err == nil {
		t.Error("an unknown surface opened")
	}
	// A rule about SQL cannot look into changes of another kind, and says so.
	if _, err := (SQLRule{Table: "t"}).match(config.DriverSurface, []Change{{Name: "a", SQL: "DROP TABLE t"}}, nil); err == nil {
		t.Error("an SQL rule passed changes that it cannot read")
	}
}

// The interface needs nothing but the standard library, so a surface can be
// written without any of Seigo's other packages.
func TestSurfaceInterfaceIsStandardLibraryOnly(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "surface.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range file.Imports {
		if strings.Contains(i.Path.Value, ".") {
			t.Errorf("surface.go imports %s", i.Path.Value)
		}
	}
}
