package diskspace

import "syscall"

// blockSize is the unit of the counts of statfs(2). That is the fragment size, and
// some network file systems have a block size that is larger.
func blockSize(fs *syscall.Statfs_t) uint64 {
	if fs.Frsize > 0 {
		return uint64(fs.Frsize)
	}
	return uint64(fs.Bsize)
}
