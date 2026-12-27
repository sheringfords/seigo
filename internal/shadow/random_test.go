package shadow

import (
	"crypto/rand"
	"errors"
	"strings"
	"testing"
)

func testHex(n int) string {
	s, err := randomHex(n)
	if err != nil {
		panic(err)
	}
	return s
}

type brokenSource struct{}

func (brokenSource) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

// A random source that fails ends the operation that asked, and not the server.
func TestRandomSourceFailureIsAnError(t *testing.T) {
	old := rand.Reader
	rand.Reader = brokenSource{}
	defer func() { rand.Reader = old }()
	if id, err := randomHex(8); err == nil || id != "" || !strings.Contains(err.Error(), "no entropy") {
		t.Fatalf("got %q, %v", id, err)
	}
	m := NewManager(Options{})
	if _, _, err := m.claim(t.Context(), "s", "verify", StateVerifying, 0); err == nil || !strings.Contains(err.Error(), "no entropy") {
		t.Fatalf("claim: %v", err)
	}
}
