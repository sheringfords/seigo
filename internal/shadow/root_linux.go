package shadow

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"unsafe"
)

const (
	capNetAdmin = 12
	capSysAdmin = 21

	cgroup2Magic  = 0x63677270
	umountDetach  = 2 // MNT_DETACH
	atRecursive   = 0x8000
	sysMountAttr  = 442 // mount_setattr, the same number on every processor
	attrReadOnly  = 0x1 // MOUNT_ATTR_*
	attrNoSetuid  = 0x2
	attrNoDevices = 0x4
	attrNoExecute = 0x8

	oldRoot = "/old"
)

// startSandbox runs this program with argv in new namespaces and in cgroup.
func startSandbox(cgroup string, argv []string) (int, error) {
	runtime.LockOSThread() // the kernel ends the child with the thread that started it
	cmd := exec.Command("/proc/self/exe", argv...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	uid, gid := os.Geteuid(), os.Getegid()
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWPID | syscall.CLONE_NEWNS | syscall.CLONE_NEWNET | syscall.CLONE_NEWIPC | syscall.CLONE_NEWUTS,
		// The command is the worker's user, whose files it works on.
		UidMappings: []syscall.SysProcIDMap{{ContainerID: uid, HostID: uid, Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: gid, HostID: gid, Size: 1}},
		// They count only in the new namespaces, and InitSandbox gives them up.
		AmbientCaps: []uintptr{capNetAdmin, capSysAdmin},
		Pdeathsig:   syscall.SIGKILL,
	}
	if cgroup != "" {
		dir, err := os.Open(cgroup)
		if err != nil {
			return 0, err
		}
		defer dir.Close()
		cmd.SysProcAttr.UseCgroupFD, cmd.SysProcAttr.CgroupFD = true, int(dir.Fd())
	}
	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("new namespaces, or a place in the cgroup, are refused: %w", err)
	}
	err := cmd.Wait()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0, nil
	case errors.As(err, &exit) && exit.ExitCode() >= 0:
		return exit.ExitCode(), nil
	}
	return 137, nil // killed
}

// ownCgroups takes the cgroup of this process.
func ownCgroups() (*cgroups, error) {
	const root = "/sys/fs/cgroup"
	var st syscall.Statfs_t
	if err := syscall.Statfs(root, &st); err != nil || int64(st.Type) != cgroup2Magic {
		return nil, errors.Join(errors.New("this machine has no cgroup v2 at "+root), err)
	}
	own, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return nil, err
	}
	return delegatedCgroups(root, string(own), os.Getpid())
}

// binding puts the file or directory from at the path to of the new root, or a
// link to from.
type binding struct {
	from, to string
	link     bool
	attrs    uint64
}

// bindings finds what the new root has, while the paths still lead to it. What
// comes later lies on top of what comes earlier.
func bindings(a sandboxArgs) ([]binding, error) {
	var all []binding
	for _, path := range systemFiles {
		if path == "/proc" { // it gets its own
			continue
		}
		info, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, err
		}
		from, err := filepath.EvalSymlinks(path)
		if err != nil { // a link to nowhere, like many an /etc/resolv.conf
			continue
		}
		system := slices.ContainsFunc(systemFiles, func(s string) bool { return strings.HasPrefix(from, s+"/") })
		all = append(all, binding{from: from, to: path, link: info.Mode()&fs.ModeSymlink != 0 && system, attrs: attrReadOnly | attrNoSetuid | attrNoDevices})
	}
	for _, path := range systemDevices {
		all = append(all, binding{from: path, to: path, attrs: attrNoSetuid | attrNoExecute})
	}
	for _, list := range []struct {
		paths []string
		attrs uint64
	}{{a.read, attrReadOnly | attrNoSetuid | attrNoDevices}, {a.write, attrNoSetuid | attrNoDevices}} {
		for _, path := range list.paths {
			from, err := filepath.EvalSymlinks(path)
			if err != nil {
				return nil, err
			}
			all = append(all, binding{from: from, to: path, attrs: list.attrs})
		}
	}
	return all, nil
}

// changeRoot leaves this machine's files. The new root is an empty file system in
// memory with only what the command may use, so there is no path to anything else:
// no key of the worker, no socket of its user.
func changeRoot(a sandboxArgs) error {
	work, err := os.Getwd()
	if err != nil {
		return err
	}
	all, err := bindings(a)
	if err != nil {
		return err
	}
	step := func(what string, err error) error {
		if err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		return nil
	}
	// Nothing that happens here shows outside.
	if err := step("mounts of its own", syscall.Mount("none", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, "")); err != nil {
		return err
	}
	const base = "/tmp" // any directory that is there: the mount moves away from it
	if err := errors.Join(step("the new root", syscall.Mount("tmpfs", base, "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV, "size=1m,mode=0755")),
		os.Mkdir(base+oldRoot, 0o700)); err != nil {
		return err
	}
	if err := step("pivot_root", syscall.PivotRoot(base, base+oldRoot)); err != nil {
		return err
	}
	if err := os.Chdir("/"); err != nil {
		return err
	}
	for _, b := range all {
		if err := step(b.to, b.make()); err != nil {
			return err
		}
	}
	if err := os.MkdirAll("/proc", 0o755); err != nil {
		return err
	}
	if err := step("/proc", syscall.Mount("proc", "/proc", "proc", syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, "")); err != nil {
		return err
	}
	for link, to := range map[string]string{"/dev/fd": "/proc/self/fd", "/dev/stdin": "/proc/self/fd/0", "/dev/stdout": "/proc/self/fd/1", "/dev/stderr": "/proc/self/fd/2"} {
		if err := os.Symlink(to, link); err != nil {
			return err
		}
	}
	if err := step("leaving the old root", syscall.Unmount(oldRoot, umountDetach)); err != nil {
		return err
	}
	if err := os.Remove(oldRoot); err != nil {
		return err
	}
	if err := step("a read-only root", mountAttrs("/", 0, attrReadOnly|attrNoSetuid|attrNoDevices)); err != nil {
		return err
	}
	// The name of this machine is not for the command, and "localhost" resolves.
	if err := step("a host name of its own", syscall.Sethostname([]byte("localhost"))); err != nil {
		return err
	}
	return os.Chdir(work)
}

func (b binding) make() error {
	if err := os.MkdirAll(filepath.Dir(b.to), 0o755); err != nil {
		return err
	}
	if b.link {
		return os.Symlink(b.from, b.to)
	}
	from := oldRoot + b.from
	info, err := os.Stat(from)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(b.to); err != nil { // else a directory that is already there has it
		if info.IsDir() {
			err = os.Mkdir(b.to, 0o755)
		} else {
			err = os.WriteFile(b.to, nil, 0o644)
		}
		if err != nil {
			return err
		}
	}
	if err := syscall.Mount(from, b.to, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return err
	}
	return mountAttrs(b.to, atRecursive, b.attrs)
}

// mountAttrs adds attrs to the mount at path, and with atRecursive to all that are
// beneath it. It needs Linux 5.12.
func mountAttrs(path string, flags uintptr, attrs uint64) error {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return err
	}
	set := [4]uint64{attrs} // struct mount_attr: set, clear, propagation, user namespace
	at := -100              // AT_FDCWD
	if _, _, e := syscall.Syscall6(sysMountAttr, uintptr(at), uintptr(unsafe.Pointer(p)), flags, uintptr(unsafe.Pointer(&set)), unsafe.Sizeof(set), 0); e != 0 {
		return fmt.Errorf("mount_setattr: %w", e)
	}
	return nil
}
