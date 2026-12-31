package conformance

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const internalPath = "github.com/sheringfords/seigo/internal/"

// layers orders the packages under internal/. A package may import its own layer
// and those before it, never a later one. A new package needs a place here.
var layers = []struct {
	name     string
	packages string
}{
	{"foundation", "model atomicfile backlog canonjson capped diskspace envfile evidence identity linearize logging metrics proof tenancy testpaths tracectx"},
	{"decision", "policy rules"},
	{"configuration", "config statedir"},
	{"store", "store"},
	{"state", "airlock authority concurrency epoch gitfence ifc lease memory permit"},
	{"transport", "alert broker ifc/ifchttp notify protocol reconcile speculate"},
	{"enforcement", "admission archive change effectkernel engine feedback guard shadow tx witness"},
	{"surface", "adapters/codemode adapters/effect adapters/inference adapters/workflow mcp proxy server"},
	{"harness", "adapters/livetest conformance dst sim testintent"},
}

const (
	storeLayer     = 3
	transportLayer = 5
)

// legacyImports are the imports that break a rule below and are still there. The
// list may only get shorter: an entry that is no longer needed fails the test.
var legacyImports = map[string]string{
	"memory net/http":  "the handler of /v1/memory lives beside the store of the entries",
	"statedir os/exec": "asks git where the repository keeps its state",
}

// decisionImports is all that a package of the decision layer may import: no
// clock of its own, no files, no processes, no network and no store.
var decisionImports = strings.Fields(`bytes context encoding/json errors fmt io math mime net/url regexp slices sort
	strconv strings sync time gopkg.in/yaml.v3 ` + internalPath + "model " + internalPath + "policy")

// source is what the layering rules look at in one package.
type source struct {
	imports map[string]string // import path to the first file that has it
	uses    map[string]string // "package.Name" and ".Method" to the first position
}

func parseInternal(t *testing.T) map[string]source {
	t.Helper()
	root := filepath.Join(repoRoot(t), "internal")
	packages := map[string]source{}
	fset := token.NewFileSet()
	// Every file counts, whatever its build tags are.
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == "testdata" {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		name := filepath.ToSlash(rel)
		if _, ok := packages[name]; !ok {
			packages[name] = source{map[string]string{}, map[string]string{}}
		}
		return readSource(fset, file, packages[name])
	})
	if err != nil {
		t.Fatal(err)
	}
	return packages
}

func readSource(fset *token.FileSet, file *ast.File, into source) error {
	names := map[string]string{} // local name to import path
	for _, spec := range file.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return err
		}
		if _, ok := into.imports[path]; !ok {
			into.imports[path] = fset.Position(spec.Pos()).String()
		}
		name := path[strings.LastIndex(path, "/")+1:]
		if spec.Name != nil {
			name = spec.Name.Name
		}
		names[name] = path
	}
	ast.Inspect(file, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok {
			use := "." + sel.Sel.Name
			if x, ok := sel.X.(*ast.Ident); ok && names[x.Name] != "" {
				use = names[x.Name] + use
			}
			if _, ok := into.uses[use]; !ok {
				into.uses[use] = fset.Position(sel.Pos()).String()
			}
		}
		return true
	})
	return nil
}

// layerErrors names every import that breaks a rule, and what is out of date in
// the lists above.
func layerErrors(packages map[string]source, legacy map[string]string) []string {
	level := map[string]int{}
	for i, l := range layers {
		for _, p := range strings.Fields(l.packages) {
			level[p] = i
		}
	}
	var out []string
	for p := range level {
		if _, ok := packages[p]; !ok {
			out = append(out, p+" has a layer and does not exist")
		}
	}
	used := map[string]bool{}
	for p, src := range packages {
		at, ok := level[p]
		if !ok {
			out = append(out, p+" has no layer: give it one in layering_test.go")
			continue
		}
		for path, pos := range src.imports {
			breaks := ""
			short, ours := strings.CutPrefix(path, internalPath)
			to, known := level[short]
			switch {
			case ours && known && to > at:
				breaks = fmt.Sprintf("the %s layer imports the %s layer", layers[at].name, layers[to].name)
			case layers[at].name == "decision" && !slices.Contains(decisionImports, path):
				breaks = "a decision has no use for it"
			case at < transportLayer && (path == "net/http" || path == "os/exec"):
				breaks = "it is below the transport layer"
			case p == "effectkernel" && (path == "net/http" || path == "os/exec"):
				breaks = "a surface gives it the Call that sends"
			default:
				continue
			}
			key := p + " " + short
			if used[key] = true; legacy[key] == "" {
				out = append(out, fmt.Sprintf("%s: %s imports %s: %s", pos, p, short, breaks))
			}
		}
		if layers[at].name == "decision" {
			for _, use := range []string{"time.Now", "time.Since", "time.Until", "time.Sleep", "time.After", "time.AfterFunc", "time.NewTimer", "time.NewTicker", "time.Tick"} {
				if pos := src.uses[use]; pos != "" {
					out = append(out, fmt.Sprintf("%s: %s calls %s: the caller gives the time", pos, p, use))
				}
			}
		}
		// Only package permit claims a run or uses a claim. The others that name
		// these methods implement or wrap the store.
		if !slices.Contains([]string{"permit", "store", "dst", "sim"}, p) {
			for _, use := range []string{".ClaimDispatchLease", ".ClaimWithEvents", ".ClaimAbsentRetryLease", ".UseDispatch"} {
				if pos := src.uses[use]; pos != "" {
					out = append(out, fmt.Sprintf("%s: %s calls %s: claim through package permit", pos, p, use[1:]))
				}
			}
		}
	}
	for key := range legacy {
		if !used[key] {
			out = append(out, "legacyImports: "+key+" is gone: remove the entry")
		}
	}
	slices.Sort(out)
	return out
}

func TestPackageLayers(t *testing.T) {
	packages := parseInternal(t)
	if len(packages) < 40 || len(packages["server"].imports) < 20 || packages["policy"].uses["fmt.Errorf"] == "" {
		t.Fatalf("%d packages read: the parser missed most of the source", len(packages))
	}
	for _, e := range layerErrors(packages, legacyImports) {
		t.Error(e)
	}
}

// The check itself finds what it is there for.
func TestPackageLayersFindsViolations(t *testing.T) {
	const pos = "x.go:1"
	for name, c := range map[string]struct {
		pkg, imports, uses, want string
	}{
		"network in a decision":     {"policy", "net/http", "", "policy imports net/http"},
		"process in a decision":     {"rules", "os/exec", "", "rules imports os/exec"},
		"store in a decision":       {"policy", internalPath + "store", "", "the decision layer imports the store layer"},
		"broker in a decision":      {"rules", internalPath + "broker", "", "the decision layer imports the transport layer"},
		"configuration in decision": {"policy", internalPath + "config", "", "the decision layer imports the configuration layer"},
		"files in a decision":       {"policy", "os", "", "policy imports os"},
		"clock in a decision":       {"rules", "", "time.Now", "rules calls time.Now"},
		"network in the store":      {"store", "net/http", "", "store imports net/http"},
		"network in the kernel":     {"effectkernel", "net/http", "", "effectkernel imports net/http"},
		"process in the kernel":     {"effectkernel", "os/exec", "", "effectkernel imports os/exec"},
		"server in the engine":      {"engine", internalPath + "server", "", "the enforcement layer imports the surface layer"},
		"claim outside permit":      {"server", "", ".ClaimDispatchLease", "server calls ClaimDispatchLease"},
		"package without a layer":   {"new", "", "", "new has no layer"},
	} {
		t.Run(name, func(t *testing.T) {
			packages := map[string]source{}
			for _, l := range layers {
				for _, p := range strings.Fields(l.packages) {
					packages[p] = source{map[string]string{}, map[string]string{}}
				}
			}
			if errs := layerErrors(packages, nil); len(errs) != 0 {
				t.Fatal(errs)
			}
			src := source{map[string]string{}, map[string]string{}}
			if c.imports != "" {
				src.imports[c.imports] = pos
			}
			if c.uses != "" {
				src.uses[c.uses] = pos
			}
			packages[c.pkg] = src
			errs := layerErrors(packages, nil)
			if len(errs) != 1 || !strings.Contains(errs[0], c.want) {
				t.Errorf("got %q, want %q", errs, c.want)
			}
		})
	}
	packages := maps.Clone(parseInternal(t))
	delete(packages["memory"].imports, "net/http")
	if errs := layerErrors(packages, legacyImports); len(errs) != 1 || !strings.Contains(errs[0], "memory net/http is gone") {
		t.Errorf("an entry that is not needed: %q", errs)
	}
}

// What the kernel does next is decided in one file that asks nobody: it has no
// context to wait with and does not look at a clock.
func TestKernelDecisionsArePure(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filepath.Join(repoRoot(t), "internal", "effectkernel", "decide.go"), nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	src := source{map[string]string{}, map[string]string{}}
	if err := readSource(fset, file, src); err != nil {
		t.Fatal(err)
	}
	if len(src.imports) == 0 || src.uses["config.AbsentRetryAllowed"]+src.uses[internalPath+"config.AbsentRetryAllowed"] == "" {
		t.Fatalf("the decisions are not there any more: %v", src.imports)
	}
	for _, path := range []string{"context", "database/sql", "net", "net/http", "os", "os/exec"} {
		if pos := src.imports[path]; pos != "" {
			t.Errorf("%s: imports %s", pos, path)
		}
	}
	if pos := src.uses["time.Now"]; pos != "" {
		t.Errorf("%s: looks at the clock", pos)
	}
}

// The same for everything that a package links, third-party modules included.
func TestDecisionsLinkNoTransport(t *testing.T) {
	deps := func(pkg string) []string {
		out, err := exec.Command("go", "list", "-deps", internalPath+pkg).Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.Fields(string(out))
	}
	decisions := strings.Fields(layers[1].packages)
	for i, l := range layers[:transportLayer] {
		for _, pkg := range strings.Fields(l.packages) {
			linked := deps(pkg)
			if !slices.Contains(linked, internalPath+pkg) {
				t.Fatalf("go list did not name %s", pkg)
			}
			// The SQLite library links os/exec, so nothing from the store on can
			// be without it.
			forbidden := []string{"net/http"}
			if i < storeLayer {
				forbidden = append(forbidden, "os/exec", "crypto/tls", "database/sql", internalPath+"store", internalPath+"broker")
			}
			if slices.Contains(decisions, pkg) {
				forbidden = append(forbidden, "net", "os/user", "plugin", internalPath+"config")
			}
			for _, f := range forbidden {
				if slices.Contains(linked, f) && legacyImports[pkg+" "+f] == "" {
					t.Errorf("%s links %s", pkg, f)
				}
			}
		}
	}
}

// A package that works for a request takes the context of that request. With a new
// one, an operator would wait for the connections of agents, and nobody could
// cancel the work.
func TestWorkKeepsTheContextOfItsRequest(t *testing.T) {
	packages := parseInternal(t)
	for _, name := range strings.Fields("admission airlock authority change effectkernel engine epoch gitfence ifc lease memory permit tx") {
		pkg, ok := packages[name]
		if !ok {
			t.Errorf("there is no package %s", name)
		}
		for _, use := range []string{"context.Background", "context.TODO"} {
			if at := pkg.uses[use]; at != "" {
				t.Errorf("%s: %s in a package that works for requests", at, use)
			}
		}
	}
}

// detachedWork are the places where work without the deadline of its caller gets its
// limit in another way than by context.WithTimeout around context.WithoutCancel.
var detachedWork = map[string]string{
	"cmd/seigo/main.go cmdServe":                        "the loop of the anchors is cancelled at the end, and waited for for 10 seconds",
	"internal/adapters/codemode/codemode.go handleCall": "the HTTP client has a timeout",
	"internal/guard/kernel.go StartLeaseRenewer":        "the renewer ends with the call, and the call is cut off when its claim is not renewed",
	"internal/server/drain.go detached":                 "it is cut off when the server stops, and the calls in it have their own limits",
	"internal/shadow/branch.go copyDatabase":            "dropBranch has a limit",
	"internal/shadow/promote.go Promote":                "a clock ends the work, and what is left after it has a limit",
	"internal/shadow/promote.go unlimited":              "index builds take hours; they end when the claim cannot be renewed",
	"internal/shadow/settle.go SettlePromotion":         "the work and what is left after it have limits",
	"sdk/go/seigo.go settle":                            "a fixed number of tries, each with a limit",
}

// Work that goes on when its caller has gone must end by itself: a pool without a free
// connection would hold it, and what waits for it, for ever.
func TestDetachedWorkHasALimit(t *testing.T) {
	root, fset, found := repoRoot(t), token.NewFileSet(), map[string]bool{}
	for _, dir := range []string{"cmd", "internal", "sdk/go"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			for _, decl := range file.Decls {
				name := "a variable"
				if fn, ok := decl.(*ast.FuncDecl); ok {
					name = fn.Name.Name
				}
				for _, at := range withoutLimit(decl) {
					place := filepath.ToSlash(rel) + " " + name
					found[place] = true
					if detachedWork[place] == "" {
						t.Errorf("%s: %s uses context.WithoutCancel without a time limit; use store.Detached", fset.Position(at), place)
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for place := range detachedWork {
		if !found[place] {
			t.Errorf("%s is no exception any more; remove it from the list", place)
		}
	}
}

// withoutLimit finds the uses of context.WithoutCancel that are not in the first
// argument of context.WithTimeout or WithDeadline.
func withoutLimit(in ast.Node) []token.Pos {
	isContext := func(n ast.Node, names ...string) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		x, ok := sel.X.(*ast.Ident)
		return ok && x.Name == "context" && slices.Contains(names, sel.Sel.Name)
	}
	limited := map[ast.Node]bool{}
	var bare []token.Pos
	ast.Inspect(in, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && isContext(call.Fun, "WithTimeout", "WithDeadline") && len(call.Args) > 0 {
			ast.Inspect(call.Args[0], func(n ast.Node) bool { limited[n] = true; return true })
		}
		if isContext(n, "WithoutCancel") && !limited[n] {
			bare = append(bare, n.Pos())
		}
		return true
	})
	return bare
}

func TestWithoutLimit(t *testing.T) {
	for src, want := range map[string]int{
		"context.WithTimeout(context.WithoutCancel(ctx), d)":             0,
		"context.WithTimeout(mark(context.WithoutCancel(ctx)), d)":       0,
		"write(context.WithoutCancel(ctx))":                              1,
		"context.WithCancel(context.WithoutCancel(ctx))":                 1,
		"both(context.WithoutCancel(a), context.WithoutCancel)":          2,
		"write(context.WithTimeout(ctx, f(context.WithoutCancel(ctx))))": 1,
	} {
		expr, err := parser.ParseExpr(src)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(withoutLimit(expr)); got != want {
			t.Errorf("%s: %d, want %d", src, got, want)
		}
	}
}
