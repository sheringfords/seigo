// Package diskspace says how much room a disk has.
package diskspace

import "errors"

// ErrUnknown means that this build cannot ask the operating system.
var ErrUnknown = errors.New("the free space of a disk is not known on this platform")

// Space is the room on a disk in bytes. Free is what this user may still write, so
// blocks that are kept for root do not count. A quota of the user is not in it.
type Space struct{ Free, Total uint64 }
