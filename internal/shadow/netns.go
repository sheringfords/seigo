package shadow

import (
	"errors"
	"fmt"
	"net"
	"os"
)

// InitSandbox is the first program inside the namespaces of the unshare
// profile. args are the network and the command: "loopback -- python3 -m
// unittest". It brings loopback up if asked, looks at the interfaces of its
// network namespace, gives up every privilege and becomes the command. If
// anything is not as it should be, it returns an error and nothing runs.
func InitSandbox(args []string) error {
	if len(args) < 3 || args[1] != "--" || args[0] != NetworkNone && args[0] != NetworkLoopback {
		return errors.New("want none or loopback, -- and a command")
	}
	if os.Getpid() != 1 {
		return errors.New("this is not the first process of a new PID namespace")
	}
	if args[0] == NetworkLoopback {
		if err := loopbackUp(); err != nil {
			return fmt.Errorf("loopback cannot be brought up: %w", err)
		}
	}
	up, err := net.Interfaces()
	if err != nil {
		return err
	}
	if err := checkInterfaces(up, args[0] == NetworkLoopback); err != nil {
		return err
	}
	return becomeUnprivileged(args[2:])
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
