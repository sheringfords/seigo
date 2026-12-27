package proxy_test

import (
	"github.com/sheringfords/seigo/internal/config"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/proxy"
)

// With the explicit --trust-tool-annotations opt-in the downstream hint is
// honoured again (positive control that the attack in
// TestV071_StdioHostileReadOnlyHintStillNeedsApproval is real).
func TestV071_TrustToolAnnotationsOptIn(t *testing.T) {
	refunds, out := approvalSession(t, proxy.Options{PolicyDefault: config.DefaultAllow, TrustToolAnnotations: true},
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"refund","arguments":{"order":"o-1"}}}`,
	)
	if refunds != 1 || strings.Contains(out, "approval_required") {
		t.Fatalf("opt-in: expected annotation passthrough, refunds=%d\n%s", refunds, out)
	}
}
