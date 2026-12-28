package shadow

import (
	"encoding/binary"
	"slices"
	"testing"
)

// filtered runs the filter on one system call, as the kernel does.
func filtered(t *testing.T, f []bpfInsn, arch, nr uint32, args ...uint64) uint32 {
	t.Helper()
	data := make([]byte, 64) // struct seccomp_data
	binary.LittleEndian.PutUint32(data, nr)
	binary.LittleEndian.PutUint32(data[4:], arch)
	for i, a := range args {
		binary.LittleEndian.PutUint64(data[16+8*i:], a)
	}
	var acc uint32
	for pc := 0; pc < len(f); pc++ {
		in, jump := f[pc], false
		switch in.code {
		case bpfLoad:
			acc = binary.LittleEndian.Uint32(data[in.k:])
			continue
		case bpfReturn:
			return in.k
		case bpfEqual:
			jump = acc == in.k
		case bpfAtLeast:
			jump = acc >= in.k
		case bpfAnySet:
			jump = acc&in.k != 0
		default:
			t.Fatalf("unknown instruction %#x", in.code)
		}
		if jump {
			pc += int(in.jt)
		} else {
			pc += int(in.jf)
		}
	}
	t.Fatal("the filter has no end")
	return 0
}

func TestSystemCallFilter(t *testing.T) {
	type call struct {
		name string
		nr   uint32
		args []uint64
		want uint32
	}
	// read, execve, exit_group, mount, unshare, setns, bpf and finit_module.
	numbers := map[string][8]uint32{"amd64": {0, 59, 231, 165, 272, 308, 321, 313}, "arm64": {63, 221, 94, 40, 97, 268, 280, 273}}
	for arch, p := range processors {
		f, err := seccompFilter(arch)
		if err != nil {
			t.Fatal(err)
		}
		n := numbers[arch]
		calls := []call{
			{"read", n[0], nil, seccompAllow}, {"execve", n[1], nil, seccompAllow}, {"exit_group", n[2], nil, seccompAllow},
			{"mount", n[3], nil, errPerm}, {"unshare", n[4], nil, errPerm}, {"setns", n[5], nil, errPerm}, {"bpf", n[6], nil, errPerm}, {"finit_module", n[7], nil, errPerm},
			{"io_uring_setup", 425, nil, errPerm}, {"mount_setattr", 442, nil, errPerm}, {"the last of the list", 467, nil, errPerm},
			{"clone3", 435, nil, errNoSys},
			{"a thread", p.clone, []uint64{0x3d0f00}, seccompAllow}, {"fork", p.clone, []uint64{17}, seccompAllow},
			{"a user namespace", p.clone, []uint64{0x10000000 | 17}, errPerm}, {"a mount namespace", p.clone, []uint64{0x20000 | 17}, errPerm},
			{"a network namespace", p.clone, []uint64{0x40000000}, errPerm},
			{"a Unix socket", p.socket, []uint64{1, 1}, seccompAllow}, {"IPv4", p.socket, []uint64{2, 1}, seccompAllow}, {"IPv6", p.socket, []uint64{10, 1}, seccompAllow},
			{"netlink", p.socket, []uint64{16, 3}, seccompAllow}, {"vsock", p.socket, []uint64{40, 1}, errNoFamily}, {"packet", p.socket, []uint64{17, 3}, errNoFamily},
			{"no family", p.socket, []uint64{0}, errNoFamily},
			{"TIOCSTI", p.ioctl, []uint64{0, 0x5412}, errPerm}, {"TIOCSTI with more bits", p.ioctl, []uint64{0, 0xff00005412}, errPerm},
			{"TIOCLINUX", p.ioctl, []uint64{0, 0x541c}, errPerm}, {"TCGETS", p.ioctl, []uint64{0, 0x5401}, seccompAllow},
		}
		if p.x32 {
			calls = append(calls, call{"mount in the other table", x32Calls + n[3], nil, errNoSys}, call{"read in the other table", x32Calls, nil, errNoSys})
		}
		for _, c := range calls {
			if got := filtered(t, f, p.audit, c.nr, c.args...); got != c.want {
				t.Errorf("%s: %s gives %#x, want %#x", arch, c.name, got, c.want)
			}
			if got := filtered(t, f, 0x40000003, c.nr, c.args...); got != seccompKill { // the table of i386
				t.Errorf("%s: %s of another processor gives %#x", arch, c.name, got)
			}
		}
		if all := slices.Concat(p.refused, callsOfAll); len(slices.Compact(slices.Sorted(slices.Values(all)))) != len(all) {
			t.Errorf("%s: a call is there twice", arch)
		}
	}
	if _, err := seccompFilter("riscv64"); err == nil {
		t.Error("a processor without a filter was accepted")
	}
}
