package proxy_test

import (
	"testing"

	"github.com/sheringfords/seigo/internal/testintent"
)

// The writes of these tests have an intent key, except for the tests about keys.
func TestMain(m *testing.M) {
	testintent.Install()
	m.Run()
}
