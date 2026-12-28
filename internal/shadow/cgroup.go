package shadow

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The limits of one command in the unshare profile: the same memory and number of
// processes as in a container, and two processors.
var commandLimits = []struct{ file, value string }{
	{"cpu.max", "200000 100000"},
	{"memory.max", strconv.Itoa(512 << 20)},
	{"memory.swap.max", "0"},
	{"memory.oom.group", "1"}, // all of the command, not one of its processes
	{"pids.max", "256"},
}

// workerGroup is the cgroup that a worker moves to. One with processes of its own
// cannot limit others.
const workerGroup = "worker"

// cgroupEnd is how long the processes of a cgroup may take to end.
const cgroupEnd = 10 * time.Second

// cgroups makes a cgroup for each command, beneath the one that was delegated to
// this worker.
type cgroups struct{ dir string }

// delegatedCgroups takes the cgroup that this process, pid, is in. root is where
// cgroups are mounted, and own is /proc/self/cgroup.
func delegatedCgroups(root, own string, pid int) (*cgroups, error) {
	path, ok := strings.CutPrefix(strings.TrimSpace(own), "0::/")
	if !ok || strings.Contains(path, "\n") {
		return nil, errors.New("this machine does not use cgroup v2 alone")
	}
	dir := filepath.Join(root, path)
	if filepath.Base(dir) == workerGroup {
		dir = filepath.Dir(dir) // a process of this worker, or systemd's DelegateSubgroup, was here before
	} else {
		raw, err := os.ReadFile(filepath.Join(dir, "cgroup.procs"))
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(string(raw)) != strconv.Itoa(pid) {
			return nil, fmt.Errorf("the cgroup /%s has other processes: start the worker in one of its own", path)
		}
		inside := filepath.Join(dir, workerGroup)
		if err := os.Mkdir(inside, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("the cgroup is not delegated to this user: %w", err)
		}
		if err := writeCgroup(inside, "cgroup.procs", strconv.Itoa(pid)); err != nil {
			return nil, err
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, "cgroup.controllers"))
	if err != nil {
		return nil, err
	}
	for _, c := range []string{"cpu", "memory", "pids"} {
		if !slices.Contains(strings.Fields(string(raw)), c) {
			return nil, fmt.Errorf("the cgroup controller %s is not delegated", c)
		}
	}
	if err := writeCgroup(dir, "cgroup.subtree_control", "+cpu +memory +pids"); err != nil {
		return nil, err
	}
	return &cgroups{dir: dir}, nil
}

// writeCgroup changes a file that the kernel has made. It makes none.
func writeCgroup(dir, file, value string) error {
	f, err := os.OpenFile(filepath.Join(dir, file), os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteString(value)
	return errors.Join(err, f.Close())
}

// create makes the cgroup name with the limits of a command.
func (c *cgroups) create(name string) error {
	dir := filepath.Join(c.dir, name)
	if err := os.Mkdir(dir, 0o755); err != nil {
		return fmt.Errorf("%w: %w", errSandbox, err)
	}
	return c.limit(name)
}

func (c *cgroups) limit(name string) error {
	for _, l := range commandLimits {
		err := writeCgroup(filepath.Join(c.dir, name), l.file, l.value)
		if l.file == "memory.swap.max" && errors.Is(err, fs.ErrNotExist) {
			continue // this kernel does not count swap
		}
		if err != nil {
			return fmt.Errorf("%w: no limit %s: %w", errSandbox, l.file, err)
		}
	}
	return nil
}

// remove ends every process in the cgroup name and removes it.
func (c *cgroups) remove(name string) error {
	dir := filepath.Join(c.dir, name)
	_ = writeCgroup(dir, "cgroup.kill", "1") // since Linux 5.14; the PID namespace ends them too
	var err error
	for end := time.Now().Add(cgroupEnd); ; time.Sleep(5 * time.Millisecond) {
		if err = os.Remove(dir); err == nil || errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if time.Now().After(end) {
			return fmt.Errorf("%w: %s may still run: %w", errSandbox, name, err)
		}
	}
}
