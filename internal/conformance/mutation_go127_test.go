//go:build go1.27

package conformance

// These mutants are in a file that an older Go does not compile, so there they would
// all survive.
func init() {
	mutants = append(mutants,
		mutant{name: "composite: the ML-DSA half is not checked", invariant: "I4", file: "internal/proof/composite_go127.go",
			old: "if err := mldsa.Verify(v.ml, m, signature[:n], &mldsa.Options{Context: compositeLabel}); err != nil {",
			new: "if err := mldsa.Verify(v.ml, m, signature[:n], &mldsa.Options{Context: compositeLabel}); err != nil && false {",
			pkg: "./internal/proof", run: "^TestCompositeIsNotSeparable$"},
		mutant{name: "composite: the Ed25519 half is not checked", invariant: "I4", file: "internal/proof/composite_go127.go",
			old: "if !ed25519.Verify(v.ed, m, signature[n:]) {",
			new: "if !ed25519.Verify(v.ed, m, signature[n:]) && false {",
			pkg: "./internal/proof", run: "^TestCompositeIsNotSeparable$"},
		mutant{name: "composite: the context is not signed", invariant: "I4", file: "internal/proof/composite_go127.go",
			old: "[]byte(context), h[:])",
			new: "h[:])",
			pkg: "./internal/proof", run: "^TestCompositeContext$"},
		mutant{name: "composite: the halves sign the message as it is", invariant: "I4", file: "internal/proof/composite_go127.go",
			old: "return slices.Concat([]byte(compositePrefix+compositeLabel), []byte{byte(len(context))}, []byte(context), h[:])",
			new: "_ = h\n\treturn slices.Clone(message)",
			pkg: "./internal/proof", run: "^TestCompositeIsNotSeparable$"},
	)
}
