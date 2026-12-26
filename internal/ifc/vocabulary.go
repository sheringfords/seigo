package ifc

import (
	"errors"
	"fmt"
)

// ErrUnregisteredLabel is returned for a label that is not in the Vocabulary.
var ErrUnregisteredLabel = errors.New("ifc: label is not registered")

// Vocabulary is the set of labels that callers may use. Label names are free
// text to the lattice, so a caller that could invent them could write a message
// in them. The operator registers names in the configuration; a caller chooses
// among them.
type Vocabulary struct{ known map[Label]bool }

// NewVocabulary returns the built-in labels and extra.
func NewVocabulary(extra ...string) (Vocabulary, error) {
	v := Vocabulary{known: map[Label]bool{
		LabelTrustedUser: true, LabelUntrustedWeb: true, LabelUntrustedToolOutput: true, LabelSecret: true,
		LabelUnattestedHarness: true,
	}}
	for _, name := range extra {
		ls, err := ParseLabelSet(name)
		if err != nil {
			return Vocabulary{}, err
		}
		for _, l := range ls.Labels() {
			v.known[l] = true
		}
	}
	return v, nil
}

// Check returns ErrUnregisteredLabel if ls has a label outside v.
func (v Vocabulary) Check(ls LabelSet) error {
	for _, l := range ls.labels {
		if !v.known[l] {
			return fmt.Errorf("%w: %q", ErrUnregisteredLabel, l)
		}
	}
	return nil
}
