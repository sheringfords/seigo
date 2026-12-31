package diskspace

import (
	"errors"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// The numbers are those of df, which asks in its own way.
func TestSpaceIsThatOfDf(t *testing.T) {
	dir := t.TempDir()
	got, err := Of(dir)
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		if !errors.Is(err, ErrUnknown) {
			t.Fatal(err)
		}
		return
	}
	if err != nil || got.Total == 0 || got.Free > got.Total {
		t.Fatalf("%+v, %v", got, err)
	}
	out, err := exec.Command("df", "-Pk", dir).Output()
	if err != nil {
		t.Skip("no df: ", err)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	fields := strings.Fields(lines[len(lines)-1])
	if len(fields) < 6 {
		t.Skipf("df says %q", out)
	}
	for i, v := range map[int]uint64{1: got.Total, 3: got.Free} {
		kib, err := strconv.ParseUint(fields[i], 10, 64)
		if err != nil {
			t.Skipf("df says %q", out)
		}
		// Other programs write meanwhile.
		if want := kib << 10; max(v, want)-min(v, want) > got.Total/50 {
			t.Errorf("column %d of df is %d bytes, and Of says %d", i, want, v)
		}
	}
	if _, err := Of(filepath.Join(dir, "gone")); err == nil {
		t.Error("a directory that is not there has space")
	}
}
