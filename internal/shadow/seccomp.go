package shadow

import "fmt"

// The system call filter of the unshare profile. It refuses what could undo the
// sandbox, or what reaches parts of the kernel that no test needs: mounts, new
// namespaces, modules, BPF, keys, clocks and io_uring, whose operations no filter
// sees. A program that asks gets an error and can go on.

// bpfInsn is struct sock_filter.
type bpfInsn struct {
	code   uint16
	jt, jf uint8
	k      uint32
}

// What the filter uses of classic BPF, and where struct seccomp_data has its fields.
const (
	bpfLoad    = 0x20 // BPF_LD|BPF_W|BPF_ABS
	bpfEqual   = 0x15 // BPF_JMP|BPF_JEQ|BPF_K
	bpfAtLeast = 0x35 // BPF_JMP|BPF_JGE|BPF_K
	bpfAnySet  = 0x45 // BPF_JMP|BPF_JSET|BPF_K
	bpfReturn  = 0x06 // BPF_RET|BPF_K

	dataNumber = 0
	dataArch   = 4
	dataArg0   = 16 // the low half: both processors are little-endian
	dataArg1   = 24

	seccompAllow = 0x7fff0000
	seccompKill  = 0x80000000 // the process
	seccompErrno = 0x00050000
	errPerm      = seccompErrno | 1  // EPERM
	errNoSys     = seccompErrno | 38 // ENOSYS
	errNoFamily  = seccompErrno | 97 // EAFNOSUPPORT

	x32Calls = 0x40000000 // x86-64 has a second table of system calls from here on

	// cloneNamespaces are the flags of clone that make a namespace, CLONE_NEW*.
	cloneNamespaces = 0x20000 | 0x2000000 | 0x4000000 | 0x8000000 | 0x10000000 | 0x20000000 | 0x40000000
	callClone3      = 435
	ttyInject       = 0x5412 // TIOCSTI types into a terminal
	ttyLinux        = 0x541c // TIOCLINUX does so too, on a console
)

// callsOfAll have the same number on every processor: io_uring_setup, _enter and
// _register, open_tree, move_mount, fsopen, fsconfig, fsmount, fspick,
// mount_setattr, quotactl_fd and open_tree_attr.
var callsOfAll = []uint32{425, 426, 427, 428, 429, 430, 431, 432, 433, 442, 443, 467}

// processor is what the filter has to know of one.
type processor struct {
	audit                uint32 // AUDIT_ARCH_*
	clone, socket, ioctl uint32
	x32                  bool
	refused              []uint32
}

// processors, by GOARCH. The refused calls are, in this order: mount, umount2,
// pivot_root, chroot, unshare, setns, bpf, perf_event_open, keyctl, add_key,
// request_key, kexec_load, kexec_file_load, init_module, finit_module,
// delete_module, reboot, swapon, swapoff, userfaultfd, acct, quotactl, syslog,
// settimeofday, clock_settime, adjtimex, clock_adjtime, name_to_handle_at,
// open_by_handle_at, vhangup, and on x86-64 iopl and ioperm.
var processors = map[string]processor{
	"amd64": {audit: 0xc000003e, clone: 56, socket: 41, ioctl: 16, x32: true, refused: []uint32{165, 166, 155, 161, 272, 308, 321, 298, 250, 248,
		249, 246, 320, 175, 313, 176, 169, 167, 168, 323, 163, 179, 103, 164, 227, 159, 305, 303, 304, 153, 172, 173}},
	"arm64": {audit: 0xc00000b7, clone: 220, socket: 198, ioctl: 29, refused: []uint32{40, 39, 41, 51, 97, 268, 280, 241, 219, 217,
		218, 104, 294, 105, 273, 106, 142, 224, 225, 282, 89, 60, 116, 170, 112, 171, 266, 264, 265, 58}},
}

// socketFamilies are the ones that stay inside the network namespace: AF_UNIX,
// AF_INET, AF_INET6 and AF_NETLINK. A virtual machine's AF_VSOCK, for one, leads to
// its host.
var socketFamilies = []uint32{1, 2, 10, 16}

// seccompFilter is the filter for a processor, named as in GOARCH.
func seccompFilter(arch string) ([]bpfInsn, error) {
	p, ok := processors[arch]
	if !ok {
		return nil, fmt.Errorf("no system call filter for the processor %s", arch)
	}
	end := func(result uint32) bpfInsn { return bpfInsn{code: bpfReturn, k: result} }
	// A number means another call in another table, so nothing else may run.
	f := []bpfInsn{{code: bpfLoad, k: dataArch}, {code: bpfEqual, jt: 1, k: p.audit}, end(seccompKill), {code: bpfLoad, k: dataNumber}}
	if p.x32 {
		f = append(f, bpfInsn{code: bpfAtLeast, jf: 1, k: x32Calls}, end(errNoSys))
	}
	for _, calls := range [][]uint32{p.refused, callsOfAll} {
		for _, n := range calls {
			f = append(f, bpfInsn{code: bpfEqual, jf: 1, k: n}, end(errPerm))
		}
	}
	// The flags of clone3 are in memory, where no filter can look. Without it,
	// programs use clone.
	f = append(f, bpfInsn{code: bpfEqual, jf: 1, k: callClone3}, end(errNoSys),
		bpfInsn{code: bpfEqual, jf: 4, k: p.clone}, bpfInsn{code: bpfLoad, k: dataArg0}, bpfInsn{code: bpfAnySet, jf: 1, k: cloneNamespaces}, end(errPerm), end(seccompAllow),
		bpfInsn{code: bpfEqual, jf: 5, k: p.ioctl}, bpfInsn{code: bpfLoad, k: dataArg1}, bpfInsn{code: bpfEqual, jt: 1, k: ttyInject}, bpfInsn{code: bpfEqual, jf: 1, k: ttyLinux}, end(errPerm), end(seccompAllow))
	n := uint8(len(socketFamilies))
	f = append(f, bpfInsn{code: bpfEqual, jf: n + 2, k: p.socket}, bpfInsn{code: bpfLoad, k: dataArg0})
	for i, family := range socketFamilies {
		f = append(f, bpfInsn{code: bpfEqual, jt: n - uint8(i), k: family})
	}
	return append(f, end(errNoFamily), end(seccompAllow)), nil
}
