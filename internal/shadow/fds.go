package shadow

import (
	"errors"
	"os"
	"strconv"
	"syscall"
)

// KeepFilesHere makes sure that no program that this process starts, or becomes,
// gets a file that this process has open, except standard input, output and error.
// Go does so for what it opens itself, but a process can have files from whoever
// started it.
func KeepFilesHere() error {
	d, err := os.Open("/proc/self/fd")
	if err != nil { // not on Linux
		d, err = os.Open("/dev/fd")
	}
	if err != nil {
		return err
	}
	defer d.Close()
	names, err := d.Readdirnames(-1)
	if err != nil {
		return err
	}
	if len(names) == 0 {
		return errors.New("the open files of this process are not known")
	}
	for _, name := range names {
		if fd, err := strconv.Atoi(name); err == nil && fd > 2 {
			syscall.CloseOnExec(fd) // does nothing for one that is closed by now
		}
	}
	return nil
}
