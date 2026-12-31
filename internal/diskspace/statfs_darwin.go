package diskspace

import "syscall"

func blockSize(fs *syscall.Statfs_t) uint64 { return uint64(fs.Bsize) }
