package notify

import "testing"

func mustBeATest() {
	if !testing.Testing() {
		panic("notify: TrustForTest works only in a test binary")
	}
}
