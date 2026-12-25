package canonjson

import "testing"

func TestMCPMethodAllowlistExactAndFailClosed(t *testing.T) {
	a, err := NewMCPMethodAllowlist(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range DefaultMCPPassthroughMethods {
		if !a.Allows(m) {
			t.Fatalf("default method %q refused", m)
		}
	}
	for _, m := range []string{"tools/call", "Tools/call", "TOOLS/LIST", "Ping", "resources/read", "prompts/get",
		"completion/complete", "vendor/x", "", " ping", "ping ", "tools/list\u0000", "tooIs/list", "notifications/cancelled"} {
		if a.Allows(m) {
			t.Fatalf("method %q passed the default allowlist", m)
		}
	}
	b, err := NewMCPMethodAllowlist([]string{"resources/read"})
	if err != nil || !b.Allows("resources/read") || b.Allows("Resources/read") {
		t.Fatalf("explicit opt-in: %v", err)
	}
	for _, bad := range []string{"tools/call", "Tools/Call", "", " prompts/get"} {
		if _, err := NewMCPMethodAllowlist([]string{bad}); err == nil {
			t.Fatalf("allowlist accepted %q", bad)
		}
	}
}

func TestCheckExactEnvelopeMembers(t *testing.T) {
	ok := []string{
		`{"jsonrpc":"2.0","id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"Amount":1}}}`,
		`{"jsonrpc":"2.0","id":1,"result":{}}`,
		`{"jsonrpc":"2.0","id":1,"method":"x","params":[1,2]}`,
		`{"jsonrpc":"2.0","id":1,"result":{"isError":false,"structuredContent":{"ID":1,"id":1}}}`,
		`{"jsonrpc":"2.0","id":1,"result":null}`,
	}
	for _, s := range ok {
		if err := CheckExactEnvelopeMembers([]byte(s)); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	bad := []string{
		`{"jsonrpc":"2.0","id":1,"Method":"ping"}`,
		`{"jsonrpc":"2.0","ID":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","paramſ":{"name":"x"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"Name":"x"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","ARGUMENTS":{}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"ping","result":{}}`,
		`{"jsonrpc":"2.0","id":1,"method":"ping","result":null}`,
		`{"jsonrpc":"2.0","id":1,"method":"ping","error":{"code":1,"message":"x"}}`,
		`{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-1,"message":"x"}}`,
		`{"jsonrpc":"2.0","id":1,"result":{},"error":null}`,
		`{"jsonrpc":"2.0","id":1,"result":{},"result":{}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":1},"error":null,"result":{}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"isError":true,"isError":false}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"IsError":true}}`,
		`null`,
		`[1]`,
	}
	for _, s := range bad {
		if err := CheckExactEnvelopeMembers([]byte(s)); err == nil {
			t.Fatalf("accepted %s", s)
		}
	}
}
