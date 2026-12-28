package shadow

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	prSetNoNewPrivs = 38
	prCapAmbient    = 47
	ambientClearAll = 4

	prSetSeccomp      = 22
	seccompModeFilter = 2
	capVersion3       = 0x20080522
)

// loopbackUp is "ip link set lo up". The kernel then gives it its addresses.
func loopbackUp() error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	var req struct { // struct ifreq
		name  [syscall.IFNAMSIZ]byte
		flags uint16
		_     [22]byte
	}
	copy(req.name[:], "lo")
	for _, op := range []uintptr{syscall.SIOCGIFFLAGS, syscall.SIOCSIFFLAGS} {
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), op, uintptr(unsafe.Pointer(&req))); e != 0 {
			return e
		}
		req.flags |= syscall.IFF_UP
	}
	return nil
}

// becomeUnprivileged replaces this process by the command, which can never get a
// privilege again. The root directory hides this machine's files already; Landlock,
// if the kernel has it, says once more what the command can open.
func becomeUnprivileged(a sandboxArgs) error {
	path, err := exec.LookPath(a.command[0])
	if err != nil {
		return err
	}
	filter, err := seccompFilter(runtime.GOARCH)
	if err != nil {
		return err
	}
	runtime.LockOSThread() // these settings belong to the thread that calls Exec
	// Ambient capabilities are all that a user other than root would keep over
	// execve. The empty sets take the rest away now.
	if _, _, e := syscall.RawSyscall6(syscall.SYS_PRCTL, prCapAmbient, ambientClearAll, 0, 0, 0, 0); e != 0 {
		return fmt.Errorf("the capabilities cannot be given up: %w", e)
	}
	header, none := struct{ version, pid uint32 }{version: capVersion3}, [6]uint32{}
	if _, _, e := syscall.RawSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&none)), 0); e != 0 {
		return fmt.Errorf("the capabilities cannot be given up: %w", e)
	}
	if _, _, e := syscall.RawSyscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); e != 0 {
		return fmt.Errorf("new privileges cannot be forbidden: %w", e)
	}
	if landlockABI() > 0 {
		if err := confineFiles(a.write, append(a.read, systemFiles...), systemDevices); err != nil {
			return err
		}
	}
	prog := struct { // struct sock_fprog
		n      uint16
		filter *bpfInsn
	}{uint16(len(filter)), &filter[0]}
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetSeccomp, seccompModeFilter, uintptr(unsafe.Pointer(&prog))); e != 0 {
		return fmt.Errorf("the system call filter cannot be set: %w", e)
	}
	return syscall.Exec(path, a.command, os.Environ())
}
