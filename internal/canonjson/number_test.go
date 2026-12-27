package canonjson

import (
	"errors"
	"math"
	"math/big"
	"strconv"
	"strings"
	"testing"
)

// From 2^53 on, two different numbers must never have one canonical form,
// however they are spelled.
func TestInexactNumbersAreRefusedInEverySpelling(t *testing.T) {
	for _, s := range []string{
		"9007199254740993", "9007199254740993.0", "9007199254740993e0", "9007199254740993E+0", "9007199254740993.000e0",
		"90071992547409930e-1", "900719925474099.3e1", "9.007199254740993e15", "0.9007199254740993e16",
		"9007199254740992.5", "9007199254740991.9", "-9007199254740993.0", "-9.007199254740993e15",
		"12345678901234567890.0", "1.2345678901234567890e19", "18446744073709551616", "1.00000000000000000000001e300",
	} {
		if out, err := JCS([]byte(s)); !errors.Is(err, ErrNonCanonicalJSON) {
			t.Errorf("%s became %s (%v)", s, out, err)
		}
	}
	for s, want := range map[string]string{
		"9007199254740992": "9007199254740992", "9007199254740992.0": "9007199254740992", "9007199254740992e0": "9007199254740992",
		"90071992547409920e-1": "9007199254740992", "9.007199254740992E15": "9007199254740992", "-9007199254740994.00": "-9007199254740994",
		"9007199254740991.0": "9007199254740991", "1e21": "1e+21", "1e23": "1e+23", "100000000000000000000000": "1e+23",
		"0.0000001e30": "1e+23", "1e+0000000000000000000000023": "1e+23", "1.7976931348623157e308": "1.7976931348623157e+308",
		"123456789012345680000.0": "123456789012345680000", "0.1": "0.1", "1.0": "1", "0e99999": "0", "-0.0": "0",
	} {
		if out, err := JCS([]byte(s)); err != nil || string(out) != want {
			t.Errorf("%s became %s (%v), want %s", s, out, err, want)
		}
	}
}

// FuzzNumbersDoNotCollide compares with exact arithmetic: an accepted number of
// at least 2^53 is the same number as its canonical form.
func FuzzNumbersDoNotCollide(f *testing.F) {
	for _, s := range []string{
		"9007199254740993", "9007199254740993.0", "9007199254740993e0", "90071992547409930e-1", "9007199254740992.0",
		"-9007199254740993.0", "1e23", "1.5e300", "123456789012345680000", "9007199254740991.9",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 400 {
			return
		}
		out, err := JCS([]byte(s))
		if err != nil {
			return
		}
		x, err := strconv.ParseFloat(string(out), 64)
		if err != nil || math.Abs(x) < 1<<53 {
			return // not a number, or in the exact range
		}
		// Rat can take very long for a huge exponent; a finite double has none.
		in, ok1 := new(big.Rat).SetString(strings.Trim(s, " \t\r\n"))
		canon, ok2 := new(big.Rat).SetString(string(out))
		if !ok1 || !ok2 || in.Cmp(canon) != 0 {
			t.Fatalf("%q has the canonical form %q, which is another number", s, out)
		}
	})
}
