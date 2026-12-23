package gitfence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"slices"
	"sort"
	"strings"
)

var ErrUndeclaredWrite = errors.New("gitfence: candidate modified symbol or file outside declared write intents")

// ErrStaleIntent means an intent was bound to a (generation, content_hash) that
// no longer matches the authoritative state: the agent must refresh and re-plan.
var ErrStaleIntent = errors.New("gitfence: intent bound to stale (generation, content_hash)")

// IntentState is the authoritative current state of a scope. Exists is false
// when the scope (symbol, file or package) is absent.
type IntentState struct {
	Generation  uint64
	ContentHash string
	Exists      bool
}

// CheckIntentFreshness verifies every bound intent (ContentHash or Generation
// set) against current. Unbound intents are skipped. A bound intent whose scope
// no longer exists, whose content hash differs, or whose generation differs
// (when both sides carry one) fails closed with ErrStaleIntent.
func CheckIntentFreshness(intents []IntentSpec, current func(Scope) (IntentState, error)) error {
	for _, in := range intents {
		if in.ContentHash == "" && in.Generation == 0 {
			continue
		}
		sc, err := Parse(in.Scope)
		if err != nil {
			return err
		}
		st, err := current(sc)
		if err != nil {
			return err
		}
		if !st.Exists {
			return fmt.Errorf("%w: %s no longer exists", ErrStaleIntent, in.Scope)
		}
		if in.ContentHash != "" && in.ContentHash != st.ContentHash {
			return fmt.Errorf("%w: %s content changed", ErrStaleIntent, in.Scope)
		}
		if in.Generation != 0 && st.Generation != 0 && in.Generation != st.Generation {
			return fmt.Errorf("%w: %s generation %d != %d", ErrStaleIntent, in.Scope, in.Generation, st.Generation)
		}
	}
	return nil
}

// SymbolInfo captures a parsed top-level Go symbol and its canonical body+signature hash.
type SymbolInfo struct {
	Name        string
	Scope       Scope
	ContentHash string
}

// ASTAnalysis is an early-warning structural summary of a Go source file.
// AST symbol fencing catches overlapping edits and body-level semantic changes
// early, and conservatively flags dynamic/unresolved dependencies; it NEVER
// claims to eliminate all semantic conflicts (combined-tree build/test witnesses
// remain mandatory before promotion).
type ASTAnalysis struct {
	Package             string
	Symbols             map[string]SymbolInfo // symbol name -> info
	Imports             []string
	DynamicDependencies []string // conservative warnings (reflect, unsafe, init, linkname, blank imports)

	residual string   // file-level content outside every symbol
	varOrder []string // names of package variables in source order
}

// SymbolDiff describes the hierarchical scopes touched between beforeSrc and afterSrc.
type SymbolDiff struct {
	ModifiedScopes    []Scope
	PackageWideChange bool
	Warnings          []string
}

// ExtractGoSymbols parses Go source using Go stdlib go/parser + go/ast + go/token
// and maps every top-level declaration to a validated hierarchical scope:
// repo:<repo>/pkg:<pkgPath>/file:<fileName>/sym:<symbol>.
func ExtractGoSymbols(repo, pkgPath, fileName string, src []byte) (*ASTAnalysis, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, fileName, src, parser.ParseComments)
	if err != nil {
		return nil, fmt.Errorf("gitfence: parse Go AST %s: %w", fileName, err)
	}
	analysis := &ASTAnalysis{
		Package: file.Name.Name,
		Symbols: make(map[string]SymbolInfo),
	}
	var residual []string      // everything no symbol accounts for
	var covered [][2]token.Pos // source ranges that a symbol's hash covers
	leave := func(kind, text string) { residual = append(residual, kind+"\x00"+text) }

	// Flag //go:linkname directives conservatively.
	for _, cg := range file.Comments {
		for _, c := range cg.List {
			if strings.HasPrefix(c.Text, "//go:linkname") {
				analysis.DynamicDependencies = append(analysis.DynamicDependencies, "directive:go:linkname")
			}
		}
	}

	for _, imp := range file.Imports {
		impPath := strings.Trim(imp.Path.Value, `"`)
		analysis.Imports = append(analysis.Imports, impPath)
		if imp.Name != nil {
			leave("import", imp.Name.Name+" "+impPath)
		} else {
			leave("import", impPath)
		}
		if imp.Name != nil && imp.Name.Name == "_" {
			analysis.DynamicDependencies = append(analysis.DynamicDependencies, "blank_import:"+impPath)
		}
		if impPath == "reflect" || impPath == "unsafe" || impPath == "plugin" {
			analysis.DynamicDependencies = append(analysis.DynamicDependencies, "dynamic_import:"+impPath)
		}
	}
	sort.Strings(analysis.Imports)

	prefix := fmt.Sprintf("repo:%s/pkg:%s/file:%s/sym:", repo, pkgPath, fileName)
	text := func(n ast.Node) string {
		var buf bytes.Buffer
		_ = printer.Fprint(&buf, fset, n)
		return buf.String()
	}
	// hashNode covers a declaration and every comment from start to end. The
	// printer drops comments inside a node.
	hashNode := func(n ast.Node, extra string, start, end token.Pos) string {
		covered = append(covered, [2]token.Pos{start, end})
		h := sha256.New()
		fmt.Fprintf(h, "%s\x00%s", extra, text(n))
		for _, cg := range file.Comments {
			if cg.Pos() >= start && cg.End() <= end {
				for _, c := range cg.List {
					fmt.Fprintf(h, "\x00%s", c.Text)
				}
			}
		}
		return hex.EncodeToString(h.Sum(nil))
	}
	span := func(n ast.Node, doc, comment *ast.CommentGroup) (token.Pos, token.Pos) {
		start, end := n.Pos(), n.End()
		if doc != nil {
			start = min(start, doc.Pos())
		}
		if comment != nil {
			end = max(end, comment.End())
		}
		for _, cg := range file.Comments { // a comment after it on the same line
			if cg.Pos() >= end && fset.PositionFor(cg.Pos(), false).Line == fset.PositionFor(end, false).Line {
				end = cg.End()
			}
		}
		return start, end
	}

	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			symName := d.Name.Name
			if d.Recv != nil && len(d.Recv.List) > 0 {
				recv := receiverTypeName(d.Recv.List[0].Type)
				if recv != "" {
					symName = recv + "." + symName
				}
			}
			if symName == "init" || symName == "_" {
				if symName == "init" {
					analysis.DynamicDependencies = append(analysis.DynamicDependencies, "package_init:"+fileName)
				}
				leave("func", text(d))
				continue
			}
			sc, err := Parse(prefix + symName)
			if err != nil {
				return nil, err
			}
			start, end := span(d, d.Doc, nil)
			analysis.Symbols[symName] = SymbolInfo{
				Name:        symName,
				Scope:       sc,
				ContentHash: hashNode(d, "", start, end),
			}
		case *ast.GenDecl:
			// The keyword and a comment on the whole declaration (such as
			// go:embed) belong to each of its symbols.
			context := d.Tok.String()
			if d.Doc != nil {
				for _, c := range d.Doc.List {
					context += "\x00" + c.Text
				}
				covered = append(covered, [2]token.Pos{d.Doc.Pos(), d.Doc.End()})
			}
			if d.Tok == token.CONST && d.Lparen.IsValid() {
				// Values can depend on the position in the group (iota, repeated
				// expressions), so a group with either is one unit.
				group := text(d)
				implicit := strings.Contains(group, "iota")
				for _, spec := range d.Specs {
					implicit = implicit || len(spec.(*ast.ValueSpec).Values) == 0
				}
				if implicit {
					leave("const", group)
				}
			}
			for _, spec := range d.Specs {
				switch sp := spec.(type) {
				case *ast.TypeSpec:
					symName := sp.Name.Name
					sc, err := Parse(prefix + symName)
					if err != nil {
						return nil, err
					}
					start, end := span(sp, sp.Doc, sp.Comment)
					analysis.Symbols[symName] = SymbolInfo{
						Name:        symName,
						Scope:       sc,
						ContentHash: hashNode(sp, context, start, end),
					}
				case *ast.ValueSpec:
					start, end := span(sp, sp.Doc, sp.Comment)
					h := hashNode(sp, context, start, end)
					for _, ident := range sp.Names {
						if ident.Name == "_" { // for example var _ = register()
							leave(d.Tok.String(), text(sp))
							continue
						}
						if d.Tok == token.VAR {
							analysis.varOrder = append(analysis.varOrder, ident.Name)
						}
						sc, err := Parse(prefix + ident.Name)
						if err != nil {
							return nil, err
						}
						analysis.Symbols[ident.Name] = SymbolInfo{
							Name:        ident.Name,
							Scope:       sc,
							ContentHash: h,
						}
					}
				}
			}
		}
	}
	for _, cg := range file.Comments { // build tags, directives, cgo preambles
		if !slices.ContainsFunc(covered, func(r [2]token.Pos) bool { return cg.Pos() >= r[0] && cg.End() <= r[1] }) {
			for _, c := range cg.List {
				leave("comment", c.Text)
			}
		}
	}
	analysis.residual = strings.Join(residual, "\x00\x00")
	sort.Strings(analysis.DynamicDependencies)
	analysis.DynamicDependencies = slices.Compact(analysis.DynamicDependencies)
	return analysis, nil
}

func receiverTypeName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		return receiverTypeName(t.X)
	case *ast.IndexExpr:
		return receiverTypeName(t.X)
	case *ast.IndexListExpr:
		return receiverTypeName(t.X)
	default:
		return ""
	}
}

// DiffGoSymbols compares beforeSrc and afterSrc using AST symbol hashes and
// returns the exact modified hierarchical scopes. A package rename, a change of
// imported packages or a parse failure widens to repo:<repo>/pkg:<pkgPath>. Any
// other change that no tracked symbol accounts for adds the file's scope, also
// when tracked symbols changed too: init, blank declarations, import names,
// build tags and other free comments, const groups with implicit values, the
// order of variables, and creating or deleting the file.
func DiffGoSymbols(repo, pkgPath, fileName string, beforeSrc, afterSrc []byte) (*SymbolDiff, error) {
	pkgScope, err := Parse(fmt.Sprintf("repo:%s/pkg:%s", repo, pkgPath))
	if err != nil {
		return nil, err
	}
	diff := &SymbolDiff{}
	if bytes.Equal(beforeSrc, afterSrc) {
		return diff, nil
	}

	var before, after *ASTAnalysis
	if len(beforeSrc) > 0 {
		before, err = ExtractGoSymbols(repo, pkgPath, fileName, beforeSrc)
		if err != nil {
			diff.PackageWideChange = true
			diff.ModifiedScopes = []Scope{pkgScope}
			diff.Warnings = append(diff.Warnings, "unparseable_before_source")
			return diff, nil
		}
	}
	if len(afterSrc) > 0 {
		after, err = ExtractGoSymbols(repo, pkgPath, fileName, afterSrc)
		if err != nil {
			diff.PackageWideChange = true
			diff.ModifiedScopes = []Scope{pkgScope}
			diff.Warnings = append(diff.Warnings, "unparseable_after_source")
			return diff, nil
		}
	}

	if after != nil {
		diff.Warnings = append(diff.Warnings, after.DynamicDependencies...)
	}
	if before != nil && after != nil {
		if before.Package != after.Package || !slices.Equal(before.Imports, after.Imports) {
			diff.PackageWideChange = true
			diff.ModifiedScopes = []Scope{pkgScope}
			return diff, nil
		}
	}
	if before == nil && after != nil && len(after.DynamicDependencies) > 0 {
		diff.PackageWideChange = true
		diff.ModifiedScopes = []Scope{pkgScope}
		return diff, nil
	}

	seen := map[string]Scope{}
	if before != nil {
		for sym, bInfo := range before.Symbols {
			if after == nil {
				seen[bInfo.Scope.String()] = bInfo.Scope
				continue
			}
			aInfo, ok := after.Symbols[sym]
			if !ok || aInfo.ContentHash != bInfo.ContentHash {
				seen[bInfo.Scope.String()] = bInfo.Scope
			}
		}
	}
	if after != nil {
		for sym, aInfo := range after.Symbols {
			if before == nil {
				seen[aInfo.Scope.String()] = aInfo.Scope
				continue
			}
			if _, ok := before.Symbols[sym]; !ok {
				seen[aInfo.Scope.String()] = aInfo.Scope
			}
		}
	}

	if len(seen) == 0 || before == nil || after == nil || before.residual != after.residual || !sameVarOrder(before, after) {
		fileScope, fErr := Parse(fmt.Sprintf("repo:%s/pkg:%s/file:%s", repo, pkgPath, fileName))
		if fErr == nil {
			seen[fileScope.String()] = fileScope
		} else {
			seen[pkgScope.String()] = pkgScope
		}
	}

	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		diff.ModifiedScopes = append(diff.ModifiedScopes, seen[k])
	}
	return diff, nil
}

// sameVarOrder reports whether the variables in both versions keep their
// relative order, which decides the order of their initialization.
func sameVarOrder(a, b *ASTAnalysis) bool {
	common := func(x, y *ASTAnalysis) (out []string) {
		for _, n := range x.varOrder {
			if slices.Contains(y.varOrder, n) {
				out = append(out, n)
			}
		}
		return out
	}
	return slices.Equal(common(a, b), common(b, a))
}

// CheckDeclaredScopes verifies that every touched scope is covered by (equal to
// or a descendant of) at least one declared write scope.
func CheckDeclaredScopes(declared []Scope, touched []Scope) error {
	for _, t := range touched {
		covered := false
		for _, d := range declared {
			// Strict segment hierarchy, never string prefix.
			if d.Covers(t) {
				covered = true
				break
			}
		}
		if !covered {
			return fmt.Errorf("%w: %s", ErrUndeclaredWrite, t.String())
		}
	}
	return nil
}
