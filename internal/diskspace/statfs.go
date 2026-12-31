//go:build darwin || linux

package diskspace

import (
	"errors"
	"syscall"
)

// Of returns the space of the disk that has dir.
func Of(dir string) (Space, error) {
	var fs syscall.Statfs_t
	err := syscall.Statfs(dir, &fs)
	for errors.Is(err, syscall.EINTR) {
		err = syscall.Statfs(dir, &fs)
	}
	if err != nil {
		return Space{}, err
	}
	unit := blockSize(&fs)
	return Space{Free: fs.Bavail * unit, Total: fs.Blocks * unit}, nil
}
