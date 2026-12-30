package main

import (
	"fmt"

	"github.com/sheringfords/seigo/internal/store"
)

// shownOutput is what a terminal gets of the answer of a target. An answer that is no
// text could change the terminal, so it is shown in base64.
func shownOutput(output string) string {
	text, encoding := store.EncodeOutput(output)
	if encoding == "" {
		return text
	}
	return fmt.Sprintf("(%d bytes, %s) %s", len(output), encoding, text)
}
