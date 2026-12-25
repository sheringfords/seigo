//go:build !darwin && !linux

package main

import "os"

// isTerminal cannot tell here, so nothing is taken for a terminal.
func isTerminal(*os.File) bool { return false }
