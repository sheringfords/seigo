package model

import (
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
)

func TestDecimalHasOneFormPerValue(t *testing.T) {
	for text, want := range map[string]string{
		"0": "0", "-0": "0", "0.000": "0", "0e9": "0", "50": "50", "50.00": "50", "+50": "50", "5e1": "50", "5E+1": "50", "500e-1": "50",
		"007.50": "7.5", ".5": "0.5", "5.": "5", "-1.250": "-1.25", "1e-3": "0.001", "12345e-2": "123.45",
		"9007199254740993": "9007199254740993", "123456789012345678901234567890.12": "123456789012345678901234567890.12",
	} {
		d, err := ParseDecimal(text)
		if err != nil || d.String() != want || d != MustDecimal(want) {
			t.Errorf("%q: %s %v, want %s", text, d, err, want)
		}
	}
	for _, text := range []string{"", "-", ".", "e5", "1e", "1e401", "1e-401", "1e99999999999999999999", "NaN", "Inf", "-inf", "0x10", "0x1p4", "1_000", "1,5", " 1", "1 ",
		"--1", "1.2.3", "1.-2", "٣", strings.Repeat("9", 1001),
		strings.Repeat("9", 1000) + "e1", strings.Repeat("9", 501), strings.Repeat("9", 500) + "e1", "0." + strings.Repeat("0", 500) + "1", "1" + strings.Repeat("0", 200) + "e301"} {
		if d, err := ParseDecimal(text); !errors.Is(err, ErrDecimal) {
			t.Errorf("%.20q was read as %.20s", text, d)
		}
	}
}

// Whatever was read can be written and read again, at every limit.
func TestDecimalIsReadAgain(t *testing.T) {
	nines, zeros := strings.Repeat("9", 500), strings.Repeat("0", 499)
	limit := MustDecimal(nines + "." + nines)
	tiny := MustDecimal("0." + zeros + "1")
	numbers := []Decimal{limit, tiny, limit.Sub(tiny), limit.Sub(tiny).Add(tiny), MustDecimal("0").Sub(limit), MustDecimal("0")}
	for _, text := range []string{"1e400", "1e-400", strings.Repeat("9", 100) + "e400", "0." + strings.Repeat("9", 100) + "e-400", nines + "e-400", strings.Repeat("0", 900) + "7e400"} {
		numbers = append(numbers, MustDecimal(text))
	}
	for _, f := range []float64{math.MaxFloat64, math.SmallestNonzeroFloat64, 2.2250738585072014e-308} {
		d, ok := DecimalFromFloat(f)
		if !ok {
			t.Fatalf("%v has no decimal", f)
		}
		numbers = append(numbers, d)
	}
	for _, d := range numbers {
		if again, err := ParseDecimal(d.String()); err != nil || again != d {
			t.Errorf("%.40s: %v", d, err)
		}
		var read, bare, text, raw Decimal
		written, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(json.Unmarshal(written, &read), json.Unmarshal([]byte(d.String()), &bare), text.Scan(d.String()), raw.Scan([]byte(d.String()))); err != nil || read != d || bare != d || text != d || raw != d {
			t.Errorf("%.40s through JSON and SQL: %v", d, err)
		}
	}
}

func TestDecimalIsExact(t *testing.T) {
	d := MustDecimal
	if a, b := 0.1, 0.2; a+b == 0.3 {
		t.Fatal("the control: a float64 is not exact")
	}
	if sum := d("0.1").Add(d("0.2")); sum != d("0.3") || sum.Cmp(d("0.3")) != 0 {
		t.Fatalf("0.1 + 0.2 = %s", sum)
	}
	if got := d("0.3").Sub(d("0.1")).Sub(d("0.2")); !got.IsZero() || got.Sign() != 0 {
		t.Fatalf("0.3 - 0.1 - 0.2 = %s", got)
	}
	big := d("9007199254740993") // 2^53 + 1
	if big.Cmp(d("9007199254740992")) != 1 || big.Sub(d("1")) != d("9007199254740992") || d("9007199254740992").Cmp(big) != -1 {
		t.Fatal("whole numbers above 2^53 are not exact")
	}
	for _, c := range []struct {
		a, b string
		want int
	}{{"-1", "1", -1}, {"-2", "-1", -1}, {"-0.5", "-0.49", -1}, {"1.10", "1.1", 0}, {"100", "99.999999999999999999999", 1}, {"0", "-0.1", 1}, {"0.05", "0.5", -1}} {
		if got := d(c.a).Cmp(d(c.b)); got != c.want {
			t.Errorf("%s against %s: %d", c.a, c.b, got)
		}
	}
	if got := d("-1.5").Add(d("0.25")); got != d("-1.25") || got.Sign() != -1 {
		t.Errorf("-1.5 + 0.25 = %s", got)
	}
}

func TestDecimalAndFloats(t *testing.T) {
	for f, want := range map[float64]string{0.1: "0.1", 50: "50", 1e21: "1000000000000000000000", -2.5: "-2.5", 0: "0"} {
		d, ok := DecimalFromFloat(f)
		if !ok || d.String() != want {
			t.Errorf("%v: %s %v", f, d, ok)
		}
		if back, exact := d.Float64(); back != f || !exact {
			t.Errorf("%s: %v %v", d, back, exact)
		}
	}
	for _, f := range []float64{math.MaxFloat64, math.SmallestNonzeroFloat64} {
		if d, ok := DecimalFromFloat(f); !ok || d.IsZero() {
			t.Errorf("%v has no decimal", f)
		}
	}
	for _, f := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if _, ok := DecimalFromFloat(f); ok {
			t.Errorf("%v is a decimal", f)
		}
	}
	for _, s := range []string{"9007199254740993", "0.10000000000000000001", "1e399"} {
		if _, exact := MustDecimal(s).Float64(); exact {
			t.Errorf("%s fits into a float64", s)
		}
	}
}

func TestDecimalJSON(t *testing.T) {
	type doc struct {
		Max Decimal `json:"max,omitzero"`
	}
	for raw, want := range map[string]string{`{"max":50}`: "50", `{"max":50.10}`: "50.1", `{"max":"50.10"}`: "50.1", `{"max":9007199254740993}`: "9007199254740993",
		`{"max":1e2}`: "100", `{"max":null}`: "0", `{}`: "0"} {
		var d doc
		if err := json.Unmarshal([]byte(raw), &d); err != nil || d.Max.String() != want {
			t.Errorf("%s: %s %v", raw, d.Max, err)
		}
	}
	for _, raw := range []string{`{"max":"NaN"}`, `{"max":""}`, `{"max":true}`, `{"max":[1]}`, `{"max":{}}`} {
		if err := json.Unmarshal([]byte(raw), &doc{}); err == nil {
			t.Errorf("%s was read", raw)
		}
	}
	if raw, err := json.Marshal([]doc{{}, {MustDecimal("0.30")}}); err != nil || string(raw) != `[{},{"max":"0.3"}]` {
		t.Errorf("%s %v", raw, err)
	}
}

func TestParseCurrency(t *testing.T) {
	for _, s := range []string{"USD", "usd", "Eur", "AED", "ZWG", "JPY", "MAD", "CAD"} {
		if got, err := ParseCurrency(s); err != nil || got != strings.ToUpper(s) {
			t.Errorf("%s: %q %v", s, got, err)
		}
	}
	for _, s := range []string{"", "US", "USDT", "XXX", "XTS", "DM", "D A", " US", "\nCA", "ſek", "$"} {
		if got, err := ParseCurrency(s); !errors.Is(err, ErrCurrency) {
			t.Errorf("%q is the currency %q", s, got)
		}
	}
}
