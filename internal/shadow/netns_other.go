//go:build !linux

package shadow

import "errors"

var errNeedsLinux = errors.New("network namespaces need Linux")

func loopbackUp() error                 { return errNeedsLinux }
func becomeUnprivileged([]string) error { return errNeedsLinux }
