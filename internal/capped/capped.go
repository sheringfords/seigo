// Package capped bounds the output of a command that Seigo keeps.
package capped

import (
	"bytes"
	"strings"
	"unicode"
)

// Output is an io.Writer for a command's output. It keeps the first bytes and
// goes on reading the rest, so that a command with much output neither fills
// the memory nor blocks. Leading white space is dropped.
//
// It is for one writer at a time. exec.Cmd has one if Stdout and Stderr are
// the same Output.
type Output struct {
	max int
	buf bytes.Buffer
	cut bool // more than white space followed after max bytes
}

// New returns an Output that keeps limit bytes, and none if limit is negative.
func New(limit int) *Output { return &Output{max: max(limit, 0)} }

func (o *Output) Write(p []byte) (int, error) {
	n := len(p)
	if o.buf.Len() == 0 {
		p = bytes.TrimLeftFunc(p, unicode.IsSpace)
	}
	keep := min(len(p), o.max-o.buf.Len())
	o.buf.Write(p[:keep])
	if !o.cut && len(bytes.TrimSpace(p[keep:])) > 0 {
		o.cut = true
	}
	return n, nil
}

// Text returns what was kept, without the white space around it. If more
// output followed, marker is at the end.
func (o *Output) Text(marker string) string {
	if o.cut {
		return o.buf.String() + marker
	}
	return strings.TrimSpace(o.buf.String())
}
