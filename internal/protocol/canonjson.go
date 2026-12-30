package protocol

import (
	"encoding/json"
	"slices"

	"github.com/sheringfords/seigo/internal/canonjson"
)

// The canonical JSON form and the reading of JSON-RPC messages are part of
// this protocol but live in canonjson, which has no other dependencies. These
// are the same functions, types and errors under their protocol names.

type (
	MCPMessage         = canonjson.MCPMessage
	KeyPlace           = canonjson.KeyPlace
	MCPMethodAllowlist = canonjson.MCPMethodAllowlist
)

const (
	AmbiguousReplyReason = canonjson.AmbiguousReplyReason
	MCPToolsCall         = canonjson.MCPToolsCall
	MetaIntentKey        = canonjson.MetaIntentKey
)

var (
	ErrNonCanonicalJSON  = canonjson.ErrNonCanonicalJSON
	ErrAmbiguousEnvelope = canonjson.ErrAmbiguousEnvelope

	// DefaultMCPPassthroughMethods is a copy; changing it changes no proxy.
	DefaultMCPPassthroughMethods = slices.Clone(canonjson.DefaultMCPPassthroughMethods)
)

func JCS(data []byte) ([]byte, error) { return canonjson.JCS(data) }

func JCSValue(v any) ([]byte, error) { return canonjson.JCSValue(v) }

func FoldKey(k string) string { return canonjson.FoldKey(k) }

func CheckExactKeys(raw []byte, names ...string) error {
	return canonjson.CheckExactKeys(raw, names...)
}

func CheckExactEnvelopeMembers(raw []byte) error { return canonjson.CheckExactEnvelopeMembers(raw) }

func MCPIDKey(raw []byte) string { return canonjson.MCPIDKey(raw) }

func MCPMessages(contentType string, body []byte) ([]MCPMessage, bool) {
	return canonjson.MCPMessages(contentType, body)
}

func IsAmbiguousReply(reason string) bool { return canonjson.IsAmbiguousReply(reason) }

func NewMCPMethodAllowlist(extra []string) (MCPMethodAllowlist, error) {
	return canonjson.NewMCPMethodAllowlist(extra)
}

func ValidateMCPPassthroughMethods(extra []string) error {
	return canonjson.ValidateMCPPassthroughMethods(extra)
}

// CallKeys is canonjson.CallKeys.
func CallKeys(params json.RawMessage, place *KeyPlace) ([]string, error) {
	return canonjson.CallKeys(params, place)
}

// CarryKey is canonjson.CarryKey.
func CarryKey(body []byte, place *KeyPlace, key string) ([]byte, error) {
	return canonjson.CarryKey(body, place, key)
}
