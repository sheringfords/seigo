package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"
)

// Decimal is an exact decimal number. Money and budgets are compared and added
// with it, because a float64 cannot hold 0.1, nor every whole number above 2^53.
//
// It has one form for each value, so == compares values: "50", 50.0 and 5e1 are
// the same Decimal. The zero value is 0.
type Decimal struct {
	text string // without an exponent or needless zeros, "" for 0
}

// A number with more is refused, not rounded. The last limit is for each side of the
// point in the form that String writes, so that whatever was read can be read again.
// The largest float64 has 309 digits there, and the smallest 324.
const (
	maxDecimalExponent = 400
	maxDecimalInput    = 1000
	maxDecimalSide     = 500
)

// ErrDecimal means that a text is no decimal number, or one out of range.
var ErrDecimal = errors.New("not a decimal number")

// ParseDecimal reads a decimal number with an optional sign, fraction and exponent.
// It never rounds. NaN, infinity, hexadecimal numbers and separators are errors.
func ParseDecimal(s string) (Decimal, error) {
	bad := fmt.Errorf("%w: %.80q", ErrDecimal, s)
	rest, negative := s, false
	if rest != "" && (rest[0] == '-' || rest[0] == '+') {
		negative, rest = rest[0] == '-', rest[1:]
	}
	exponent := 0
	if i := strings.IndexAny(rest, "eE"); i >= 0 {
		e, err := strconv.Atoi(rest[i+1:])
		if err != nil || e > maxDecimalExponent || e < -maxDecimalExponent {
			return Decimal{}, bad
		}
		rest, exponent = rest[:i], e
	}
	whole, fraction, _ := strings.Cut(rest, ".")
	digits := whole + fraction
	if digits == "" || len(digits) > maxDecimalInput || strings.Trim(digits, "0123456789") != "" {
		return Decimal{}, bad
	}
	d := newDecimal(negative, digits, len(fraction)-exponent)
	if whole, _, _ := strings.Cut(strings.TrimPrefix(d.text, "-"), "."); len(whole) > maxDecimalSide || d.scale() > maxDecimalSide {
		return Decimal{}, bad
	}
	return d, nil
}

// newDecimal is digits with the last scale of them behind the point.
func newDecimal(negative bool, digits string, scale int) Decimal {
	if scale < 0 {
		digits, scale = digits+strings.Repeat("0", -scale), 0
	}
	if len(digits) <= scale {
		digits = strings.Repeat("0", scale-len(digits)+1) + digits
	}
	whole := strings.TrimLeft(digits[:len(digits)-scale], "0")
	fraction := strings.TrimRight(digits[len(digits)-scale:], "0")
	if whole == "" && fraction == "" {
		return Decimal{}
	}
	text := whole
	if whole == "" {
		text = "0"
	}
	if fraction != "" {
		text += "." + fraction
	}
	if negative {
		text = "-" + text
	}
	return Decimal{text}
}

// MustDecimal is ParseDecimal for constants.
func MustDecimal(s string) Decimal {
	d, err := ParseDecimal(s)
	if err != nil {
		panic(err)
	}
	return d
}

// DecimalFromFloat returns the shortest decimal number that names f, which is what
// JSON shows of it: 0.1 gives 0.1. It is false for NaN and infinity.
func DecimalFromFloat(f float64) (Decimal, bool) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return Decimal{}, false
	}
	d, err := ParseDecimal(strconv.FormatFloat(f, 'e', -1, 64))
	return d, err == nil
}

// Float64 returns the nearest float64, and whether it names d exactly in the sense
// of DecimalFromFloat.
func (d Decimal) Float64() (float64, bool) {
	f, err := strconv.ParseFloat(d.String(), 64)
	if err != nil {
		return f, false
	}
	back, ok := DecimalFromFloat(f)
	return f, ok && back == d
}

func (d Decimal) String() string {
	if d.text == "" {
		return "0"
	}
	return d.text
}

// IsZero also makes the json option omitzero work.
func (d Decimal) IsZero() bool { return d.text == "" }

// Sign returns -1, 0 or 1.
func (d Decimal) Sign() int {
	switch {
	case d.text == "":
		return 0
	case d.text[0] == '-':
		return -1
	}
	return 1
}

// scaled returns d times 10^scale. scale is at least the number of digits behind
// the point.
func (d Decimal) scaled(scale int) *big.Int {
	whole, fraction, _ := strings.Cut(d.String(), ".")
	n, _ := new(big.Int).SetString(whole+fraction+strings.Repeat("0", scale-len(fraction)), 10)
	return n
}

func (d Decimal) scale() int {
	_, fraction, _ := strings.Cut(d.text, ".")
	return len(fraction)
}

// Cmp returns -1, 0 or 1 as d is less than, equal to or greater than o.
func (d Decimal) Cmp(o Decimal) int {
	scale := max(d.scale(), o.scale())
	return d.scaled(scale).Cmp(o.scaled(scale))
}

// Add returns d + o exactly. The sum of two numbers that were read can have one digit
// more than ParseDecimal takes. One that is not above a number that was read, such as
// what is spent of a limit, can always be read again.
func (d Decimal) Add(o Decimal) Decimal {
	scale := max(d.scale(), o.scale())
	return fromScaled(new(big.Int).Add(d.scaled(scale), o.scaled(scale)), scale)
}

// Sub returns d - o exactly.
func (d Decimal) Sub(o Decimal) Decimal {
	scale := max(d.scale(), o.scale())
	return fromScaled(new(big.Int).Sub(d.scaled(scale), o.scaled(scale)), scale)
}

func fromScaled(n *big.Int, scale int) Decimal {
	return newDecimal(n.Sign() < 0, new(big.Int).Abs(n).String(), scale)
}

// MarshalJSON writes a string, because many JSON readers turn a number into a
// float64.
func (d Decimal) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }

// UnmarshalJSON reads a string or a number, and takes the digits as they are written.
func (d *Decimal) UnmarshalJSON(raw []byte) error {
	text := string(raw)
	if text == "null" {
		return nil
	}
	if strings.HasPrefix(text, `"`) {
		if err := json.Unmarshal(raw, &text); err != nil {
			return err
		}
	}
	got, err := ParseDecimal(text)
	if err != nil {
		return err
	}
	*d = got
	return nil
}

// Scan implements sql.Scanner for a text column.
func (d *Decimal) Scan(v any) (err error) {
	switch text := v.(type) {
	case string:
		*d, err = ParseDecimal(text)
	case []byte:
		*d, err = ParseDecimal(string(text))
	default:
		err = fmt.Errorf("%w: %T", ErrDecimal, v)
	}
	return err
}
