package shadow

import (
	"encoding/binary"
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// Landlock's system calls have the same numbers on every architecture.
const (
	sysLandlockCreateRuleset = 444
	sysLandlockAddRule       = 445
	sysLandlockRestrictSelf  = 446

	landlockVersion     = 1 // LANDLOCK_CREATE_RULESET_VERSION
	landlockPathBeneath = 1 // LANDLOCK_RULE_PATH_BENEATH
	openPath            = 0x200000
)

// Rights of Landlock, LANDLOCK_ACCESS_FS_*.
const (
	fsExecute     = 1 << 0
	fsWriteFile   = 1 << 1
	fsReadFile    = 1 << 2
	fsReadDir     = 1 << 3
	fsFirst       = 1<<13 - 1 // all of ABI 1: also removing and making files
	fsRefer       = 1 << 13   // ABI 2
	fsTruncate    = 1 << 14   // ABI 3
	fsIoctlDev    = 1 << 15   // ABI 5
	fsResolveUnix = 1 << 16   // ABI 9: connecting to a Unix socket by its path

	fsRead = fsExecute | fsReadFile | fsReadDir
	// The kernel refuses any other right for something that is not a directory.
	fsOfFiles = fsExecute | fsWriteFile | fsReadFile | fsTruncate | fsIoctlDev | fsResolveUnix
)

// landlockABI is the version of Landlock that this kernel has, or 0.
func landlockABI() int {
	v, _, e := syscall.Syscall(sysLandlockCreateRuleset, 0, 0, landlockVersion)
	if e != 0 {
		return 0
	}
	return int(v)
}

// confineFiles lets this thread, and the program that it becomes, use nothing
// but write (everything beneath), read (reading and executing) and devices.
// The thread must have given up gaining privileges.
func confineFiles(write, read, devices []string) error {
	abi := landlockABI()
	if abi < 1 {
		return fmt.Errorf("this kernel has no Landlock")
	}
	all := uint64(fsFirst)
	for _, r := range []struct {
		since int
		right uint64
	}{{2, fsRefer}, {3, fsTruncate}, {5, fsIoctlDev}, {landlockSocketsABI, fsResolveUnix}} {
		if abi >= r.since {
			all |= r.right
		}
	}
	// The kernel takes a shorter struct landlock_ruleset_attr as one with
	// zeros in the rest: its first field are the rights that are controlled.
	fd, _, e := syscall.Syscall(sysLandlockCreateRuleset, uintptr(unsafe.Pointer(&all)), unsafe.Sizeof(all), 0)
	if e != 0 {
		return fmt.Errorf("landlock_create_ruleset: %w", e)
	}
	defer syscall.Close(int(fd))
	for _, dir := range write {
		if err := allowBeneath(int(fd), dir, all); err != nil {
			return err
		}
	}
	for _, r := range []struct {
		paths  []string
		rights uint64
	}{{read, fsRead}, {devices, fsOfFiles &^ fsExecute}} {
		for _, path := range r.paths {
			// What is not there cannot be read, and is not needed.
			if err := allowBeneath(int(fd), path, all&r.rights); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	if _, _, e := syscall.RawSyscall(sysLandlockRestrictSelf, fd, 0, 0); e != 0 {
		return fmt.Errorf("landlock_restrict_self: %w", e)
	}
	return nil
}

// allowBeneath gives rights to path and everything beneath it.
func allowBeneath(ruleset int, path string, rights uint64) error {
	fd, err := syscall.Open(path, openPath|syscall.O_CLOEXEC, 0)
	if err != nil {
		return &os.PathError{Op: "landlock", Path: path, Err: err}
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return &os.PathError{Op: "landlock", Path: path, Err: err}
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		rights &= fsOfFiles
	}
	var rule [12]byte // struct landlock_path_beneath_attr is packed
	binary.NativeEndian.PutUint64(rule[:], rights)
	binary.NativeEndian.PutUint32(rule[8:], uint32(fd))
	if _, _, e := syscall.Syscall6(sysLandlockAddRule, uintptr(ruleset), landlockPathBeneath, uintptr(unsafe.Pointer(&rule[0])), 0, 0, 0); e != 0 {
		return &os.PathError{Op: "landlock_add_rule", Path: path, Err: e}
	}
	return nil
}
