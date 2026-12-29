package model

import (
	"encoding/json"
	"time"
)

// Types of a search attribute.
const (
	AttributeString    = "string"
	AttributeInt       = "int"
	AttributeBool      = "bool"
	AttributeTimestamp = "timestamp"
)

// Attribute is a typed value by which a run can be found.
type Attribute struct {
	Type string
	Text string // of a string
	Int  int64  // of an int, 0 or 1 for a bool, microseconds since 1970 for a timestamp
}

// Attributes are the search attributes of one run, by name.
type Attributes map[string]Attribute

// Value returns the string, int64 or bool. A timestamp is a string in UTC (RFC 3339).
func (a Attribute) Value() any {
	switch a.Type {
	case AttributeInt:
		return a.Int
	case AttributeBool:
		return a.Int != 0
	case AttributeTimestamp:
		return time.UnixMicro(a.Int).UTC().Format(time.RFC3339Nano)
	default:
		return a.Text
	}
}

// MarshalJSON writes the value alone.
func (a Attribute) MarshalJSON() ([]byte, error) { return json.Marshal(a.Value()) }
