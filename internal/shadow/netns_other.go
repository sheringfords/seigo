//go:build !linux

package shadow

import "errors"

var errNeedsLinux = errors.New("the unshare profile needs Linux")

func loopbackUp() error                          { return errNeedsLinux }
func changeRoot(sandboxArgs) error               { return errNeedsLinux }
func becomeUnprivileged(sandboxArgs) error       { return errNeedsLinux }
func startSandbox(string, []string) (int, error) { return 0, errNeedsLinux }
func ownCgroups() (*cgroups, error)              { return nil, errNeedsLinux }
func landlockABI() int                           { return 0 }
