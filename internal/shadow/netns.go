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

// How the unshare profile treats this machine's files.
const (
	filesConfined = "confined" // Landlock allows only what is listed
	filesExposed  = "exposed"  // the command can open what the worker's user can
)

// landlockSocketsABI is the first version of Landlock that also controls
// connecting to a Unix socket by its path.
const landlockSocketsABI = 9

// sandboxFiles is what a confined command can open besides systemFiles and
// systemDevices: write with everything beneath it, and read only to read and
// execute.
type sandboxFiles struct{ write, read []string }

// systemFiles are what programs need to start. /etc is not on the list as a
// whole, because it is a likely place for the worker's key.
var systemFiles = []string{"/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/nix/store", "/proc", "/sys/devices/system/cpu",
	"/etc/alternatives", "/etc/ca-certificates", "/etc/gai.conf", "/etc/group", "/etc/host.conf", "/etc/hosts", "/etc/ld.so.cache",
	"/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/localtime", "/etc/locale.alias", "/etc/mime.types", "/etc/nsswitch.conf", "/etc/os-release",
	"/etc/passwd", "/etc/pki/tls/certs", "/etc/protocols", "/etc/resolv.conf", "/etc/services", "/etc/ssl/certs", "/etc/ssl/openssl.cnf", "/etc/timezone"}

var systemDevices = []string{"/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom"}

// InitSandbox is the first program inside the namespaces of the unshare
// profile. args are the network, how files are treated, and the command:
// "loopback confined rw=/job/work ro=/opt/tools -- python3 -m unittest". It
// brings loopback up if asked, looks at the interfaces of its network
// namespace, gives up every privilege and all other files, and becomes the
// command. If anything is not as it should be, it returns an error and nothing
// runs.
func InitSandbox(args []string) error {
	network, files, command, err := parseSandboxArgs(args)
	if err != nil {
		return err
	}
	if os.Getpid() != 1 {
		return errors.New("this is not the first process of a new PID namespace")
	}
	if network == NetworkLoopback {
		if err := loopbackUp(); err != nil {
			return fmt.Errorf("loopback cannot be brought up: %w", err)
		}
	}
	up, err := net.Interfaces()
	if err != nil {
		return err
	}
	if err := checkInterfaces(up, network == NetworkLoopback); err != nil {
		return err
	}
	return becomeUnprivileged(command, files)
}

func parseSandboxArgs(args []string) (network string, files *sandboxFiles, command []string, err error) {
	end := slices.Index(args, "--")
	if end < 2 || end == len(args)-1 || args[0] != NetworkNone && args[0] != NetworkLoopback {
		return "", nil, nil, errors.New("want none or loopback, confined or exposed, -- and a command")
	}
	switch args[1] {
	case filesExposed:
		if end > 2 {
			return "", nil, nil, errors.New("exposed files need no list")
		}
	case filesConfined:
		files = &sandboxFiles{}
		for _, a := range args[2:end] {
			mode, path, _ := strings.Cut(a, "=")
			switch {
			case !filepath.IsAbs(path):
				return "", nil, nil, fmt.Errorf("%q is not a list entry with an absolute path", a)
			case mode == "rw":
				files.write = append(files.write, path)
			case mode == "ro":
				files.read = append(files.read, path)
			default:
				return "", nil, nil, fmt.Errorf("%q is neither rw= nor ro=", a)
			}
		}
	default:
		return "", nil, nil, fmt.Errorf("unknown treatment of files %q", args[1])
	}
	return args[0], files, args[end+1:], nil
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
