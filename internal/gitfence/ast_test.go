package gitfence

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/concurrency"
)

func TestStrictHierarchicalSegmentParsingAndNoPrefixCollision(t *testing.T) {
	sAuth, err := Parse("repo:app/pkg:auth")
	if err != nil {
		t.Fatal(err)
	}
	sAuthz, err := Parse("repo:app/pkg:authz/file:check.go/sym:Allow")
	if err != nil {
		t.Fatal(err)
	}
	// Strict segment parsing: pkg:auth MUST NOT overlap pkg:authz!
	if overlaps(sAuth, sAuthz) {
		t.Fatalf("unsafe string-prefix collision between %s and %s", sAuth, sAuthz)
	}
	sAuthChild, err := Parse("repo:app/pkg:auth/file:login.go/sym:Login")
	if err != nil {
		t.Fatal(err)
	}
	if !overlaps(sAuth, sAuthChild) {
		t.Fatalf("expected %s to overlap child %s", sAuth, sAuthChild)
	}
}

func TestASTSymbolExtractionDiffAndDynamicWarnings(t *testing.T) {
	before := []byte(`package calc

func Add(a, b int) int { return a + b }
func Sub(a, b int) int { return a - b }
`)
	after := []byte(`package calc

func Add(a, b int) int { return a + b + 1 } // body-level semantic change
func Sub(a, b int) int { return a - b }
`)
	diff, err := DiffGoSymbols("app", "calc", "calc.go", before, after)
	if err != nil {
		t.Fatal(err)
	}
	if diff.PackageWideChange {
		t.Fatal("expected symbol-scoped diff, not package-wide")
	}
	if len(diff.ModifiedScopes) != 1 || diff.ModifiedScopes[0].String() != "repo:app/pkg:calc/file:calc.go/sym:Add" {
		t.Fatalf("expected only sym:Add modified, got %+v", diff.ModifiedScopes)
	}

	// Dynamic dependencies (reflect + init) must be flagged conservatively.
	dynSrc := []byte(`package calc
import "reflect"
func init() {}
func Inspect(v any) string { return reflect.TypeOf(v).String() }
`)
	analysis, err := ExtractGoSymbols("app", "calc", "dyn.go", dynSrc)
	if err != nil {
		t.Fatal(err)
	}
	if len(analysis.DynamicDependencies) < 2 {
		t.Fatalf("expected conservative dynamic warnings for reflect + init, got %v", analysis.DynamicDependencies)
	}

	// CheckDeclaredScopes rejects undeclared symbol edits.
	declSub, _ := Parse("repo:app/pkg:calc/file:calc.go/sym:Sub")
	if err := CheckDeclaredScopes([]Scope{declSub}, diff.ModifiedScopes); !errors.Is(err, ErrUndeclaredWrite) {
		t.Fatalf("expected ErrUndeclaredWrite, got %v", err)
	}
	declPkg, _ := Parse("repo:app/pkg:calc")
	if err := CheckDeclaredScopes([]Scope{declPkg}, diff.ModifiedScopes); err != nil {
		t.Fatalf("package-level write scope should cover child symbol: %v", err)
	}
}

func TestAcquireIntentsReadWriteMatrix(t *testing.T) {
	ctrl := New(nil)
	ctx := context.Background()

	// 1. Disjoint symbol writes coexist when no read dependency conflicts.
	lFoo, err := ctrl.AcquireIntents(ctx, []IntentSpec{
		{Scope: "repo:app/pkg:calc/file:calc.go/sym:Add", Mode: ModeWrite, Generation: 1, ContentHash: "h1"},
		{Scope: "repo:app/pkg:calc/file:calc.go/sym:Helper", Mode: ModeRead, Generation: 1, ContentHash: "h2"},
	}, "run-1", "agent-a", time.Minute)
	if err != nil {
		t.Fatalf("agent-a acquire: %v", err)
	}
	defer func() { _ = ctrl.Release(ctx, lFoo) }()

	// Agent B reads the same Helper AND writes disjoint sym:Sub -> coexists cleanly!
	lBar, err := ctrl.AcquireIntents(ctx, []IntentSpec{
		{Scope: "repo:app/pkg:calc/file:calc.go/sym:Sub", Mode: ModeWrite, Generation: 1, ContentHash: "h3"},
		{Scope: "repo:app/pkg:calc/file:calc.go/sym:Helper", Mode: ModeRead, Generation: 1, ContentHash: "h2"},
	}, "run-2", "agent-b", time.Minute)
	if err != nil {
		t.Fatalf("expected disjoint write + shared read to coexist: %v", err)
	}
	defer func() { _ = ctrl.Release(ctx, lBar) }()

	// Agent C tries to write Helper while A and B hold read intents on Helper -> ErrOverlap!
	if _, err := ctrl.AcquireIntents(ctx, []IntentSpec{
		{Scope: "repo:app/pkg:calc/file:calc.go/sym:Helper", Mode: ModeWrite},
	}, "run-3", "agent-c", time.Minute); !errors.Is(err, ErrOverlap) {
		t.Fatalf("expected ErrOverlap writing active read dependency, got %v", err)
	}

	// Agent D tries package-wide write while child reads/writes are active -> ErrOverlap!
	if _, err := ctrl.AcquireIntents(ctx, []IntentSpec{
		{Scope: "repo:app/pkg:calc", Mode: ModeWrite},
	}, "run-4", "agent-d", time.Minute); !errors.Is(err, ErrOverlap) {
		t.Fatalf("expected ErrOverlap for package-wide write over active children, got %v", err)
	}
}

func TestSymbolWithAndWithoutFileSegmentIsSameSymbol(t *testing.T) {
	bare, err := Parse("repo:app/pkg:calc/sym:Discount")
	if err != nil {
		t.Fatal(err)
	}
	filed, err := Parse("repo:app/pkg:calc/file:calc.go/sym:Discount")
	if err != nil {
		t.Fatal(err)
	}
	other, _ := Parse("repo:app/pkg:calc/file:calc.go/sym:DiscountRate")
	otherPkg, _ := Parse("repo:app/pkg:calcx/sym:Discount")
	if !conflicts(bare, ModeWrite, filed, ModeWrite) || !conflicts(filed, ModeWrite, bare, ModeRead) {
		t.Fatal("same symbol named with and without file segment must conflict on write")
	}
	if conflicts(bare, ModeRead, filed, ModeRead) {
		t.Fatal("shared reads must coexist")
	}
	if overlaps(filed, other) || overlaps(bare, otherPkg) {
		t.Fatal("distinct symbols or packages must not overlap")
	}
	if err := CheckDeclaredScopes([]Scope{bare}, []Scope{filed}); err != nil {
		t.Fatalf("bare symbol declaration must cover its file-qualified form: %v", err)
	}

	ctx := context.Background()
	c := New(concurrency.NewController())
	l, err := c.AcquireIntents(ctx, []IntentSpec{{Scope: bare.String(), Mode: ModeWrite}}, "run-1", "agent-1", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Release(ctx, l) }()
	if _, err := c.AcquireIntents(ctx, []IntentSpec{{Scope: filed.String(), Mode: ModeWrite}}, "run-2", "agent-2", time.Minute); !errors.Is(err, ErrOverlap) {
		t.Fatalf("expected ErrOverlap across scope spellings, got %v", err)
	}
}

func TestCheckIntentFreshness(t *testing.T) {
	state := map[string]IntentState{
		"repo:app/pkg:calc/sym:Add": {ContentHash: "h1", Generation: 3, Exists: true},
	}
	current := func(s Scope) (IntentState, error) { return state[s.String()], nil }
	ok := []IntentSpec{
		{Scope: "repo:app/pkg:calc/sym:Add", Mode: ModeRead, ContentHash: "h1", Generation: 3},
		{Scope: "repo:app/pkg:calc/sym:Unbound", Mode: ModeRead}, // unbound: skipped
	}
	if err := CheckIntentFreshness(ok, current); err != nil {
		t.Fatalf("fresh intents rejected: %v", err)
	}
	for name, in := range map[string]IntentSpec{
		"content":    {Scope: "repo:app/pkg:calc/sym:Add", ContentHash: "h0"},
		"generation": {Scope: "repo:app/pkg:calc/sym:Add", ContentHash: "h1", Generation: 2},
		"deleted":    {Scope: "repo:app/pkg:calc/sym:Gone", ContentHash: "h9"},
	} {
		if err := CheckIntentFreshness([]IntentSpec{in}, current); !errors.Is(err, ErrStaleIntent) {
			t.Fatalf("%s: expected ErrStaleIntent, got %v", name, err)
		}
	}
	if err := CheckIntentFreshness([]IntentSpec{{Scope: "repo:app/../x", ContentHash: "h"}}, current); err == nil {
		t.Fatal("invalid scope must be rejected")
	}
}

// Every pair changes the tracked function F and, beside it, something that no
// symbol accounts for. The file's scope must be reported too.
func TestMixedChangesWidenToTheFile(t *testing.T) {
	const f1, f2 = "\nfunc F() int { return 1 }\n", "\nfunc F() int { return 2 }\n"
	for name, c := range map[string][2]string{
		"init":           {"func init() { a() }", "func init() { b() }"},
		"blank var":      {"var _ = 1", "var _ = register()"},
		"import name":    {`import x "fmt"`, `import y "fmt"`},
		"build tag":      {"//go:build a\n", "//go:build b\n"},
		"iota":           {"const (\n A = iota\n B\n)", "const (\n B = iota\n A\n)"},
		"implicit const": {"const (\n A = 1\n B\n)", "const (\n A = 2\n B\n)"},
		"var order":      {"var a = f()\nvar b = g()", "var b = g()\nvar a = f()"},
		"free comment":   {"//go:linkname a b\n\nvar z = 1", "//go:linkname a c\n\nvar z = 1"},
	} {
		src := func(top, f string) []byte {
			if name == "build tag" {
				return []byte(top + "\npackage p\n" + f)
			}
			return []byte("package p\n\n" + top + "\n" + f)
		}
		d, err := DiffGoSymbols("app", "p", "p.go", src(c[0], f1), src(c[1], f2))
		if err != nil {
			t.Fatal(err)
		}
		wide := false
		for _, s := range d.ModifiedScopes {
			wide = wide || s.String() == "repo:app/pkg:p/file:p.go" || s.String() == "repo:app/pkg:p"
		}
		if !wide {
			t.Errorf("%s: only %v", name, d.ModifiedScopes)
		}
	}
	// A directive on a variable, and a comment inside another function, belong
	// to those symbols.
	d, err := DiffGoSymbols("app", "p", "p.go", []byte("package p\n\n//go:embed a\nvar e string\n\nfunc G() {\n\t// one\n}\n"+f1),
		[]byte("package p\n\n//go:embed b\nvar e string\n\nfunc G() {\n\t// two\n}\n"+f2))
	if err != nil || len(d.ModifiedScopes) != 3 {
		t.Errorf("got %v, %v", d.ModifiedScopes, err)
	}
	// Two symbols and nothing else stay symbols.
	d, _ = DiffGoSymbols("app", "p", "p.go", []byte("package p\n"+f1), []byte("package p\n"+f2+"\n// H is new.\nfunc H() {}\n"))
	if len(d.ModifiedScopes) != 2 {
		t.Errorf("got %v", d.ModifiedScopes)
	}
	// Creating or deleting a file is a change of the file.
	for _, p := range [][2][]byte{{nil, []byte("package p\n" + f1)}, {[]byte("package p\n" + f1), nil}} {
		if d, _ = DiffGoSymbols("app", "p", "p.go", p[0], p[1]); d.ModifiedScopes[0].String() != "repo:app/pkg:p/file:p.go" {
			t.Errorf("got %v", d.ModifiedScopes)
		}
	}
}
