//go:build !linux

package shadow

import "errors"

var errNeedsLinux = errors.New("network namespaces need Linux")

func loopbackUp() error                                { return errNeedsLinux }
func becomeUnprivileged([]string, *sandboxFiles) error { return errNeedsLinux }
func landlockABI() int                                 { return 0 }
