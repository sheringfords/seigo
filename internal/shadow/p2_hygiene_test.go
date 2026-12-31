package shadow

import (
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
)

func TestShadowStrictMaskingFailsClosed(t *testing.T) {
	// Unlabelled database in strict mode -> refused.
	unlabelled := &config.ShadowDatabase{Driver: "sqlite", Path: "/tmp/prod.db"}
	if err := unlabelled.CheckMaskingStrict(); err == nil || !strings.Contains(err.Error(), "allow_unmasked") {
		t.Fatalf("expected strict masking refusal on unlabelled db, got %v", err)
	}

	// Explicit allow_unmasked: true -> allowed.
	optedOut := &config.ShadowDatabase{Driver: "sqlite", Path: "/tmp/prod.db", AllowUnmasked: true}
	if err := optedOut.CheckMaskingStrict(); err != nil {
		t.Fatalf("expected allow_unmasked: true to pass, got %v", err)
	}

	// allow_unmasked: true combined with sensitive: true -> refused.
	conflict := &config.ShadowDatabase{Driver: "sqlite", Path: "/tmp/prod.db", Sensitive: true, AllowUnmasked: true}
	if err := conflict.CheckMasking(); err == nil || !strings.Contains(err.Error(), "allow_unmasked") {
		t.Fatalf("expected conflict error for allow_unmasked + sensitive, got %v", err)
	}

	// Surface driver is exempt (the surface masks its own copies).
	surf := &config.ShadowDatabase{Driver: config.DriverSurface, Surface: "custom"}
	if err := surf.CheckMaskingStrict(); err != nil {
		t.Fatalf("expected surface driver to pass strict masking, got %v", err)
	}
}
