package config

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sheringfords/seigo/internal/model"
	"github.com/sheringfords/seigo/internal/proof"
)

const (
	// maxSearchAttributes is how many attributes a file can declare. Each one that a
	// run has costs a row and an index entry.
	maxSearchAttributes = 16
	// MaxAttributeBytes is how long the value of an attribute can be.
	MaxAttributeBytes = 128
)

// attributeName has no hyphen, dot or capital: a header writes customer_id as
// Customer-Id, and a filter adds .min or .max.
var attributeName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

// ErrAttribute means that a search attribute is not declared or has a bad value. The
// error never repeats the value.
var ErrAttribute = errors.New("invalid search attribute")

func (c *Config) validateSearchAttributes() error {
	if n := len(c.SearchAttributes); n > maxSearchAttributes {
		return fmt.Errorf("search_attributes has %d names, and the limit is %d", n, maxSearchAttributes)
	}
	var errs []error
	for _, name := range sortedKeys(c.SearchAttributes) {
		switch {
		case !attributeName.MatchString(name):
			errs = append(errs, fmt.Errorf("search_attributes: the name %.80q must match %s", name, attributeName))
		case proof.IsSecretKey(name):
			errs = append(errs, fmt.Errorf("search_attributes: %q names a secret, and attributes are stored and listed as plain text", name))
		}
		switch t := c.SearchAttributes[name]; t {
		case model.AttributeString, model.AttributeInt, model.AttributeBool, model.AttributeTimestamp:
		default:
			errs = append(errs, fmt.Errorf("search_attributes: the type %.80q of %.80q must be string, int, bool or timestamp", t, name))
		}
	}
	return errors.Join(errs...)
}

// SearchAttribute reads a value of the declared attribute name. Each value has one
// spelling, except that a timestamp can have any UTC offset.
func (c *Config) SearchAttribute(name, value string) (model.Attribute, error) {
	bad := func(why string) (model.Attribute, error) {
		return model.Attribute{}, fmt.Errorf("%w %.80q: %s", ErrAttribute, name, why)
	}
	a := model.Attribute{}
	if c != nil {
		a.Type = c.SearchAttributes[name]
	}
	if a.Type == "" {
		return bad("it is not declared under search_attributes")
	}
	if proof.IsSecretKey(name) { // a Config that nobody validated
		return bad("it names a secret")
	}
	if len(value) > MaxAttributeBytes {
		return bad(fmt.Sprintf("the value has %d bytes, and the limit is %d", len(value), MaxAttributeBytes))
	}
	if value == "" {
		return bad("the value is empty")
	}
	switch a.Type {
	case model.AttributeString:
		if !utf8.ValidString(value) || strings.ContainsFunc(value, unicode.IsControl) {
			return bad("the value must be UTF-8 without control characters")
		}
		a.Text = value
	case model.AttributeInt:
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil || strconv.FormatInt(n, 10) != value {
			return bad("the value must be a decimal integer of 64 bits")
		}
		a.Int = n
	case model.AttributeBool:
		switch value {
		case "true":
			a.Int = 1
		case "false":
		default:
			return bad("the value must be true or false")
		}
	case model.AttributeTimestamp:
		t, err := time.Parse(time.RFC3339Nano, value)
		if err != nil || t.Nanosecond()%1000 != 0 {
			return bad("the value must be an RFC 3339 time with at most microseconds, such as 2026-01-31T12:00:00Z")
		}
		a.Int = t.UnixMicro()
	default:
		return bad("its type is not known")
	}
	return a, nil
}
