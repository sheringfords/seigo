package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// Transforms of a column in a database copy. A NULL stays NULL with all of
// them, so MaskNull is the one that also hides whether there was a value.
const (
	MaskKeep     = "keep"     // the column was looked at and is not sensitive
	MaskNull     = "null"     // NULL
	MaskRedact   = "redact"   // the same word in every row
	MaskHash     = "hash"     // 32 hexadecimal digits of an HMAC of the value
	MaskEmail    = "email"    // an address that nobody has, made of the HMAC
	MaskConstant = "constant" // a value that the operator chose
)

// ShadowMasking says what happens to the columns of a copy before anybody gets
// it.
type ShadowMasking struct {
	// KeyEnv names the variable with the key of hash and email. Without a key,
	// anybody could hash a list of addresses and compare.
	KeyEnv string `json:",omitempty"`
	// Transforms maps table.column, or schema.table.column, to a transform.
	// table.* takes keep only.
	Transforms map[string]MaskTransform
}

// MaskTransform is one entry. Value belongs to constant.
type MaskTransform struct {
	Kind  string
	Value string `json:",omitempty"`
}

// UnmarshalYAML reads the mapping itself, also in a version 1 file: a word that
// is misspelled or there twice must not leave a column as it is. YAML's null
// without quotes means the transform null.
func (m *ShadowMasking) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		return errors.New("masking must hold transforms and key_env")
	}
	seen := map[string]bool{}
	for i := 0; i+1 < len(node.Content); i += 2 {
		key, value := node.Content[i].Value, node.Content[i+1]
		if seen[key] {
			return fmt.Errorf("masking has %s twice", key)
		}
		seen[key] = true
		switch key {
		case "key_env":
			if err := value.Decode(&m.KeyEnv); err != nil {
				return errors.New("masking key_env must be the name of an environment variable")
			}
		case "transforms":
			if value.Kind != yaml.MappingNode {
				return errors.New("masking transforms must map table.column to a transform")
			}
			m.Transforms = map[string]MaskTransform{}
			for j := 0; j+1 < len(value.Content); j += 2 {
				name := value.Content[j].Value
				if _, ok := m.Transforms[name]; ok {
					return fmt.Errorf("masking transforms has %s twice", name)
				}
				t, err := parseMaskTransform(value.Content[j+1])
				if err != nil {
					return fmt.Errorf("masking transform of %s: %w", name, err)
				}
				m.Transforms[name] = t
			}
		default:
			return fmt.Errorf("masking has no field %s (it takes transforms and key_env)", key)
		}
	}
	return nil
}

func parseMaskTransform(node *yaml.Node) (MaskTransform, error) {
	switch {
	case node.Kind == yaml.ScalarNode && node.Tag == "!!null":
		return MaskTransform{Kind: MaskNull}, nil
	case node.Kind == yaml.ScalarNode && node.Value != MaskConstant:
		return MaskTransform{Kind: node.Value}, nil
	case node.Kind == yaml.MappingNode && len(node.Content) == 2 && node.Content[0].Value == MaskConstant &&
		node.Content[1].Kind == yaml.ScalarNode && node.Content[1].Tag != "!!null":
		return MaskTransform{Kind: MaskConstant, Value: node.Content[1].Value}, nil
	}
	return MaskTransform{}, errors.New("must be keep, null, redact, hash, email or { constant: value }")
}

// MaskRule is a transform with its column. Column is "*" for a whole table.
type MaskRule struct {
	Name string // as in the file
	SensitiveTable
	Column string
	MaskTransform
}

// SensitiveTable is a table by its exact names. Schema is empty with SQLite.
type SensitiveTable struct{ Schema, Table string }

func (t SensitiveTable) String() string {
	if t.Schema == "" {
		return t.Table
	}
	return t.Schema + "." + t.Table
}

// maskNames splits a dotted name. It takes everything that a database can quote,
// except for names with a dot, which would be ambiguous, and control characters.
func maskNames(name string) ([]string, error) {
	parts := strings.Split(name, ".")
	for _, p := range parts {
		if p == "" || len(p) > 128 || !utf8.ValidString(p) || strings.ContainsFunc(p, unicode.IsControl) {
			return nil, fmt.Errorf("%q is not a valid name", name)
		}
	}
	return parts, nil
}

func (d *ShadowDatabase) maskTable(parts []string) (SensitiveTable, bool) {
	switch {
	case len(parts) == 1 && d.Driver == "sqlite":
		return SensitiveTable{Table: parts[0]}, true
	case len(parts) == 1:
		return SensitiveTable{Schema: "public", Table: parts[0]}, true
	case len(parts) == 2 && d.Driver == "postgres":
		return SensitiveTable{Schema: parts[0], Table: parts[1]}, true
	}
	return SensitiveTable{}, false
}

// LabeledTables returns sensitive_tables by their exact names.
func (d *ShadowDatabase) LabeledTables() ([]SensitiveTable, error) {
	var out []SensitiveTable
	for _, name := range d.SensitiveTables {
		parts, err := maskNames(name)
		if err != nil {
			return nil, fmt.Errorf("sensitive_tables: %w", err)
		}
		t, ok := d.maskTable(parts)
		if !ok {
			return nil, fmt.Errorf("sensitive_tables: %q must be table, or schema.table with PostgreSQL", name)
		}
		out = append(out, t)
	}
	return out, nil
}

// MaskRules returns the transforms in the order of their names.
func (d *ShadowDatabase) MaskRules() ([]MaskRule, error) {
	if d.Masking == nil {
		return nil, nil
	}
	var out []MaskRule
	seen := map[MaskRule]string{}
	for _, name := range sortedKeys(d.Masking.Transforms) {
		parts, err := maskNames(name)
		if err != nil {
			return nil, fmt.Errorf("masking transforms: %w", err)
		}
		last := len(parts) - 1
		table, ok := d.maskTable(parts[:last])
		if !ok {
			return nil, fmt.Errorf("masking transforms: %q must be table.column, or schema.table.column with PostgreSQL", name)
		}
		r := MaskRule{Name: name, SensitiveTable: table, Column: parts[last], MaskTransform: d.Masking.Transforms[name]}
		switch r.Kind {
		case MaskKeep, MaskNull, MaskRedact, MaskHash, MaskEmail, MaskConstant:
		default:
			return nil, fmt.Errorf("masking transform of %s: must be keep, null, redact, hash, email or { constant: value }", name)
		}
		if r.Column == "*" && r.Kind != MaskKeep {
			return nil, fmt.Errorf("masking transform of %s: a whole table takes keep only", name)
		}
		same := MaskRule{SensitiveTable: table, Column: r.Column}
		if other, ok := seen[same]; ok {
			return nil, fmt.Errorf("masking transforms: %s and %s are the same column", other, name)
		}
		seen[same] = name
		out = append(out, r)
	}
	return out, nil
}

// CheckMasking refuses a masking that cannot work, and a sensitive label
// without one. Whether the transforms cover each column of what is labeled is
// known only from a copy, and is checked there.
func (d *ShadowDatabase) CheckMasking() error {
	labeled := d.Sensitive || len(d.SensitiveTables) > 0
	if d.AllowUnmasked && labeled {
		return errors.New("allow_unmasked cannot be combined with sensitive or sensitive_tables")
	}
	if d.Driver == DriverSurface && (labeled || d.Masking != nil) {
		return errors.New("sensitive, sensitive_tables and masking do not work with driver surface: the surface has to mask its copies itself")
	}
	if labeled && d.Masking == nil {
		return errors.New("the database or one of its tables is labeled sensitive, but there is no masking for its copies")
	}
	if d.Masking == nil {
		return nil
	}
	rules, err := d.MaskRules()
	if err != nil {
		return err
	}
	tables, err := d.LabeledTables()
	if err != nil {
		return err
	}
	masks := func(r MaskRule) bool { return r.Kind != MaskKeep }
	if !slices.ContainsFunc(rules, masks) {
		return errors.New("masking has no transform that masks a column")
	}
	for _, t := range tables {
		if !slices.ContainsFunc(rules, func(r MaskRule) bool { return masks(r) && r.SensitiveTable == t }) {
			return fmt.Errorf("the table %s is labeled sensitive, but masking has no transform for it", t)
		}
	}
	keyed := slices.ContainsFunc(rules, func(r MaskRule) bool { return r.Kind == MaskHash || r.Kind == MaskEmail })
	if (keyed || d.Masking.KeyEnv != "") && !reconcileEnvName.MatchString(d.Masking.KeyEnv) {
		return errors.New("masking with hash or email needs key_env, the name of an environment variable with the key") // do not repeat the value
	}
	return nil
}

// CheckMaskingStrict enforces CheckMasking and also fails closed on unlabelled
// non-surface databases unless allow_unmasked: true is explicitly set.
func (d *ShadowDatabase) CheckMaskingStrict() error {
	if err := d.CheckMasking(); err != nil {
		return err
	}
	if d.Driver == DriverSurface {
		return nil
	}
	if !d.Sensitive && len(d.SensitiveTables) == 0 && d.Masking == nil && !d.AllowUnmasked {
		return errors.New("refusing to clone unlabelled database without masking in strict/production mode; configure sensitive/sensitive_tables and masking, or set allow_unmasked: true")
	}
	return nil
}
