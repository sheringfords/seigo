package shadow

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeCgroup is a directory with the files that the kernel would make.
func fakeCgroup(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, value := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func cgroupFile(t *testing.T, path ...string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(path...))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestDelegatedCgroups(t *testing.T) {
	delegated := func(t *testing.T, procs, controllers string) string {
		root := t.TempDir()
		fakeCgroup(t, filepath.Join(root, "a/unit"), map[string]string{"cgroup.procs": procs, "cgroup.controllers": controllers, "cgroup.subtree_control": ""})
		fakeCgroup(t, filepath.Join(root, "a/unit", workerGroup), map[string]string{"cgroup.procs": ""})
		return root
	}
	const all = "cpuset cpu io memory pids\n"
	root := delegated(t, "7\n", all)
	c, err := delegatedCgroups(root, "0::/a/unit\n", 7)
	if err != nil || c.dir != filepath.Join(root, "a/unit") {
		t.Fatalf("%+v %v", c, err)
	}
	if got := cgroupFile(t, root, "a/unit/worker/cgroup.procs"); got != "7" {
		t.Errorf("the worker did not move: %q", got)
	}
	if got := cgroupFile(t, root, "a/unit/cgroup.subtree_control"); got != "+cpu +memory +pids" {
		t.Errorf("controllers: %q", got)
	}
	// Once it is there, it has the same place for its commands.
	if c, err = delegatedCgroups(delegated(t, "", all), "0::/a/unit/worker\n", 8); err != nil || filepath.Base(c.dir) != "unit" {
		t.Errorf("%+v %v", c, err)
	}
	for name, v := range map[string]struct{ own, procs, controllers string }{
		"cgroup v1":        {"4:memory:/a/unit\n0::/a/unit\n", "7", all},
		"another process":  {"0::/a/unit\n", "6\n7\n", all},
		"no pids":          {"0::/a/unit\n", "7\n", "cpu memory"},
		"no memory":        {"0::/a/unit\n", "7\n", "cpu pids"},
		"no cpu, but sets": {"0::/a/unit\n", "7\n", "cpuset memory pids"},
		"none there":       {"0::/b\n", "7\n", all},
	} {
		if c, err := delegatedCgroups(delegated(t, v.procs, v.controllers), v.own, 7); err == nil {
			t.Errorf("%s was accepted: %+v", name, c)
		}
	}
}

// A command starts only with all of its limits.
func TestCommandLimits(t *testing.T) {
	files := func() map[string]string {
		return map[string]string{"cpu.max": "max 100000", "memory.max": "max", "memory.swap.max": "max", "memory.oom.group": "0", "pids.max": "max"}
	}
	c := &cgroups{dir: t.TempDir()}
	fakeCgroup(t, filepath.Join(c.dir, "ok"), files())
	if err := c.limit("ok"); err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]string{"cpu.max": "200000 100000", "memory.max": "536870912", "memory.swap.max": "0", "memory.oom.group": "1", "pids.max": "256"} {
		if got := cgroupFile(t, c.dir, "ok", file); !strings.HasPrefix(got, want) {
			t.Errorf("%s is %q, want %q", file, got, want)
		}
		some := files()
		delete(some, file)
		fakeCgroup(t, filepath.Join(c.dir, "without "+file), some)
		if err := c.limit("without " + file); errors.Is(err, errSandbox) != (file != "memory.swap.max") {
			t.Errorf("without %s: %v", file, err)
		}
	}
	if err := c.create("ok"); !errors.Is(err, errSandbox) {
		t.Errorf("a cgroup that is there already: %v", err)
	}
	if err := os.Mkdir(filepath.Join(c.dir, "done"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := c.remove("done"); err != nil {
		t.Error(err)
	}
	if err := c.remove("done"); err != nil { // it is gone
		t.Error(err)
	}
}
