// Package ifc implements RFC-004 Information Flow Control (IFC) and taint
// tracking for agent tool calls, in the style of CaMeL / FIDES.
//
// Every value an agent handles carries a LabelSet describing where it came
// from (integrity) and how sensitive it is (confidentiality). Labels form a
// join-semilattice: combining two values yields the least upper bound (Join)
// of their labels, so taint only ever grows as data flows through tools. A
// SinkPolicy then decides, fail-closed, whether data with a given LabelSet may
// leave the system through an external sink such as HTTP, email, git push or a
// webhook.
package ifc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Label is a single taint label. Built-in labels are provided as constants;
// custom domain labels can be created with DomainLabel, SecretLabel and
// UntrustedLabel.
type Label string

const (
	// LabelTrustedUser marks data typed or approved by the authenticated
	// human principal. It is the lowest (cleanest) non-empty element of the
	// lattice and is absorbed by any untrusted label on Join.
	LabelTrustedUser Label = "trusted_user"
	// LabelUntrustedWeb marks data fetched from the open web (pages, search
	// results, RSS, scraped documents). Prompt injections typically arrive here.
	LabelUntrustedWeb Label = "untrusted_web"
	// LabelUntrustedToolOutput marks output returned by a third-party tool or
	// MCP server whose content is not under the principal's control.
	LabelUntrustedToolOutput Label = "untrusted_tool_output"
	// LabelSecret marks confidential material (credentials, tokens, private
	// keys, customer secrets) that must never reach an external sink unless
	// explicitly allowed for that exact sink.
	LabelSecret Label = "secret"
)

// Label name prefixes that classify custom labels.
const (
	prefixDomain    = "domain:"
	prefixSecret    = "secret:"
	prefixUntrusted = "untrusted:"
)

// MaxLabelLen bounds the length of a single label.
const MaxLabelLen = 128

// ErrInvalidLabel is returned for malformed label names.
var ErrInvalidLabel = errors.New("ifc: invalid label")

// DomainLabel returns a custom domain label "domain:<name>" (for example
// DomainLabel("pii") or DomainLabel("finance.payroll")). Domain labels carry
// no built-in sink semantics; list them in SinkPolicy.BlockedLabels to guard
// them.
func DomainLabel(name string) (Label, error) { return prefixed(prefixDomain, name) }

// SecretLabel returns a custom confidentiality label "secret:<name>". It is
// treated exactly like LabelSecret by the default sink policy.
func SecretLabel(name string) (Label, error) { return prefixed(prefixSecret, name) }

// UntrustedLabel returns a custom integrity label "untrusted:<name>". It is
// treated like LabelUntrustedWeb by the default sink policy and absorbs
// LabelTrustedUser on Join.
func UntrustedLabel(name string) (Label, error) { return prefixed(prefixUntrusted, name) }

func prefixed(prefix, name string) (Label, error) {
	l := Label(prefix + strings.TrimSpace(name))
	if strings.TrimSpace(name) == "" {
		return "", fmt.Errorf("%w: empty %s label name", ErrInvalidLabel, strings.TrimSuffix(prefix, ":"))
	}
	if err := l.Validate(); err != nil {
		return "", err
	}
	return l, nil
}

// Validate reports whether l is a well-formed label: 1..MaxLabelLen bytes of
// [a-z0-9_.:/-], not starting or ending with a separator.
func (l Label) Validate() error {
	s := string(l)
	if s == "" {
		return fmt.Errorf("%w: empty label", ErrInvalidLabel)
	}
	if len(s) > MaxLabelLen {
		return fmt.Errorf("%w: label longer than %d bytes", ErrInvalidLabel, MaxLabelLen)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_':
		case c == '.' || c == ':' || c == '/' || c == '-':
			if i == 0 || i == len(s)-1 {
				return fmt.Errorf("%w: %q starts or ends with a separator", ErrInvalidLabel, s)
			}
		default:
			return fmt.Errorf("%w: %q contains disallowed byte %q (allowed: a-z 0-9 _ . : / -)", ErrInvalidLabel, s, c)
		}
	}
	return nil
}

// IsUntrusted reports whether l lowers integrity (untrusted provenance).
func (l Label) IsUntrusted() bool {
	return l == LabelUntrustedWeb || l == LabelUntrustedToolOutput || strings.HasPrefix(string(l), prefixUntrusted)
}

// IsConfidential reports whether l is a confidentiality (secret) label.
func (l Label) IsConfidential() bool {
	return l == LabelSecret || strings.HasPrefix(string(l), prefixSecret)
}

// LabelSet is an immutable, canonical (sorted, de-duplicated, normalized) set
// of labels. The zero value is the lattice bottom (no taint).
//
// Normalization: LabelTrustedUser is dropped whenever any untrusted label is
// present, because data derived from both trusted and untrusted inputs has
// untrusted integrity. Join is therefore union-then-normalize, which is
// commutative, associative and idempotent.
type LabelSet struct {
	labels []Label // sorted, unique, normalized; never mutated after construction
}

// NewLabelSet builds a canonical LabelSet, rejecting invalid labels.
func NewLabelSet(labels ...Label) (LabelSet, error) {
	for _, l := range labels {
		if err := l.Validate(); err != nil {
			return LabelSet{}, err
		}
	}
	return canonical(slices.Clone(labels)), nil
}

// MustLabelSet is NewLabelSet that panics on invalid input; intended for
// constants and tests.
func MustLabelSet(labels ...Label) LabelSet {
	s, err := NewLabelSet(labels...)
	if err != nil {
		panic(err)
	}
	return s
}

func canonical(ls []Label) LabelSet {
	slices.Sort(ls)
	ls = slices.Compact(ls)
	untrusted := false
	for _, l := range ls {
		if l.IsUntrusted() {
			untrusted = true
			break
		}
	}
	if untrusted {
		ls = slices.DeleteFunc(ls, func(l Label) bool { return l == LabelTrustedUser })
	}
	if len(ls) == 0 {
		return LabelSet{}
	}
	return LabelSet{labels: slices.Clip(ls)}
}

// Join returns the least upper bound of s and others.
func (s LabelSet) Join(others ...LabelSet) LabelSet {
	n := len(s.labels)
	for _, o := range others {
		n += len(o.labels)
	}
	all := make([]Label, 0, n)
	all = append(all, s.labels...)
	for _, o := range others {
		all = append(all, o.labels...)
	}
	return canonical(all)
}

// With returns s joined with the given (validated) labels.
func (s LabelSet) With(labels ...Label) (LabelSet, error) {
	add, err := NewLabelSet(labels...)
	if err != nil {
		return s, err
	}
	return s.Join(add), nil
}

// Contains reports whether l is a member of s.
func (s LabelSet) Contains(l Label) bool {
	_, ok := slices.BinarySearch(s.labels, l)
	return ok
}

// SubsetOf reports raw set inclusion: every label of s is also in o.
func (s LabelSet) SubsetOf(o LabelSet) bool {
	for _, l := range s.labels {
		if !o.Contains(l) {
			return false
		}
	}
	return true
}

// FlowsTo reports the lattice order s ⊑ o, i.e. Join(s, o) == o. Data labelled
// s may be stored in a container labelled o without losing taint.
func (s LabelSet) FlowsTo(o LabelSet) bool { return s.Join(o).Equal(o) }

// Equal reports whether s and o contain exactly the same labels.
func (s LabelSet) Equal(o LabelSet) bool { return slices.Equal(s.labels, o.labels) }

// IsEmpty reports whether s is the lattice bottom.
func (s LabelSet) IsEmpty() bool { return len(s.labels) == 0 }

// Len returns the number of labels.
func (s LabelSet) Len() int { return len(s.labels) }

// Labels returns a copy of the sorted labels.
func (s LabelSet) Labels() []Label { return slices.Clone(s.labels) }

// HasUntrusted reports whether any label in s lowers integrity.
func (s LabelSet) HasUntrusted() bool { return slices.ContainsFunc(s.labels, Label.IsUntrusted) }

// HasConfidential reports whether any label in s is a confidentiality label.
func (s LabelSet) HasConfidential() bool { return slices.ContainsFunc(s.labels, Label.IsConfidential) }

// String renders the canonical comma-separated header form, e.g.
// "secret,untrusted_web". The empty set renders as "".
func (s LabelSet) String() string {
	parts := make([]string, len(s.labels))
	for i, l := range s.labels {
		parts[i] = string(l)
	}
	return strings.Join(parts, ",")
}

// ParseLabelSet parses the comma-separated header form produced by String.
// Surrounding whitespace around each label is ignored; empty input is the
// empty set; any invalid label fails the whole parse.
func ParseLabelSet(s string) (LabelSet, error) {
	if strings.TrimSpace(s) == "" {
		return LabelSet{}, nil
	}
	parts := strings.Split(s, ",")
	labels := make([]Label, 0, len(parts))
	for _, p := range parts {
		labels = append(labels, Label(strings.TrimSpace(p)))
	}
	return NewLabelSet(labels...)
}

// MarshalJSON encodes s as a canonical sorted JSON array (never null).
func (s LabelSet) MarshalJSON() ([]byte, error) {
	if len(s.labels) == 0 {
		return []byte("[]"), nil
	}
	var buf bytes.Buffer
	buf.WriteByte('[')
	for i, l := range s.labels {
		if i > 0 {
			buf.WriteByte(',')
		}
		// Labels are validated to a JSON-safe ASCII alphabet.
		buf.WriteByte('"')
		buf.WriteString(string(l))
		buf.WriteByte('"')
	}
	buf.WriteByte(']')
	return buf.Bytes(), nil
}

// UnmarshalJSON decodes a JSON array (or null) of labels, validating and
// canonicalizing it.
func (s *LabelSet) UnmarshalJSON(data []byte) error {
	var raw []string
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("ifc: decode label set: %w", err)
	}
	labels := make([]Label, len(raw))
	for i, r := range raw {
		labels[i] = Label(r)
	}
	out, err := NewLabelSet(labels...)
	if err != nil {
		return err
	}
	*s = out
	return nil
}
