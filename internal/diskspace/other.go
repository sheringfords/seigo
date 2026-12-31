//go:build !darwin && !linux

package diskspace

// Of cannot tell here.
func Of(string) (Space, error) { return Space{}, ErrUnknown }
