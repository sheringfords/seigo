package shadow

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// landlockSocketsABI is the first version of Landlock that also controls
// connecting to a Unix socket by its path.
const landlockSocketsABI = 9

// sandboxArgs is what StartSandbox and InitSandbox are told: "loopback
// cgroup=/sys/fs/cgroup/x/job rw=/job/work ro=/opt/tools -- python3 -m unittest".
type sandboxArgs struct {
	loopback bool
	// cgroup holds the limits of the command. "" is spelled out as "unlimited".
	cgroup string
	// The command can write what is in write, with everything beneath it, and read
	// and execute what is in read.
	write, read []string
	command     []string
}

const unlimited = "unlimited"

// systemFiles are what programs need to start. /etc is not on the list as a
// whole, because it is a likely place for the worker's key.
var systemFiles = []string{"/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/nix/store", "/proc", "/sys/devices/system/cpu",
	"/etc/alternatives", "/etc/ca-certificates", "/etc/gai.conf", "/etc/group", "/etc/host.conf", "/etc/hosts", "/etc/ld.so.cache",
	"/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/localtime", "/etc/locale.alias", "/etc/mime.types", "/etc/nsswitch.conf", "/etc/os-release",
	"/etc/passwd", "/etc/pki/tls/certs", "/etc/protocols", "/etc/resolv.conf", "/etc/services", "/etc/ssl/certs", "/etc/ssl/openssl.cnf", "/etc/timezone"}

var systemDevices = []string{"/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom"}

// StartSandbox makes the namespaces and the cgroup of one command, and starts this
// program again in them with the arguments init, which end in InitSandbox. It
// waits, and gives the exit code of the command. When it is killed, the kernel ends
// everything in the sandbox.
func StartSandbox(args []string, init ...string) (int, error) {
	a, err := parseSandboxArgs(args)
	if err != nil {
		return 0, err
	}
	return startSandbox(a.cgroup, append(init, args...))
}

// InitSandbox is the first program inside the namespaces. It brings loopback up if
// asked, looks at the interfaces of its network namespace, leaves this machine's
// files for a root directory of its own, gives up every privilege, and becomes the
// command. If anything is not as it should be, it returns an error and nothing
// runs.
func InitSandbox(args []string) error {
	a, err := parseSandboxArgs(args)
	if err != nil {
		return err
	}
	if os.Getpid() != 1 {
		return errors.New("this is not the first process of a new PID namespace")
	}
	if err := KeepFilesHere(); err != nil {
		return err
	}
	if a.loopback {
		if err := loopbackUp(); err != nil {
			return fmt.Errorf("loopback cannot be brought up: %w", err)
		}
	}
	up, err := net.Interfaces()
	if err != nil {
		return err
	}
	if err := checkInterfaces(up, a.loopback); err != nil {
		return err
	}
	if err := changeRoot(a); err != nil {
		return err
	}
	return becomeUnprivileged(a)
}

func parseSandboxArgs(args []string) (a sandboxArgs, err error) {
	end := slices.Index(args, "--")
	if end < 2 || end == len(args)-1 || args[0] != NetworkNone && args[0] != NetworkLoopback {
		return a, errors.New("want none or loopback, cgroup= or unlimited, -- and a command")
	}
	a.loopback, a.command = args[0] == NetworkLoopback, args[end+1:]
	dir, ok := strings.CutPrefix(args[1], "cgroup=")
	switch {
	case ok && filepath.IsAbs(dir):
		a.cgroup = dir
	case args[1] != unlimited:
		return a, fmt.Errorf("%q is neither cgroup= with an absolute path nor unlimited", args[1])
	}
	for _, arg := range args[2:end] {
		mode, path, _ := strings.Cut(arg, "=")
		switch {
		case !filepath.IsAbs(path) || filepath.Clean(path) != path:
			return a, fmt.Errorf("%q is not a list entry with an absolute path", arg)
		case mode == "rw":
			a.write = append(a.write, path)
		case mode == "ro":
			a.read = append(a.read, path)
		default:
			return a, fmt.Errorf("%q is neither rw= nor ro=", arg)
		}
	}
	return a, nil
}

// checkInterfaces refuses a network namespace that has a way out. Interfaces
// that are down do no harm: some kernels put tunnels into every namespace, and
// the command has no right to bring one up.
func checkInterfaces(all []net.Interface, loopback bool) error {
	found := false
	for _, i := range all {
		switch {
		case i.Flags&net.FlagUp == 0:
		case i.Flags&net.FlagLoopback == 0:
			return fmt.Errorf("the sandbox has the network interface %s", i.Name)
		default:
			found = true
		}
	}
	if found != loopback {
		return fmt.Errorf("loopback is up: %t, want %t", found, loopback)
	}
	return nil
}
