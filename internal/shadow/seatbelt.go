package shadow

import (
	"path/filepath"
	"strconv"
	"strings"
)

// The seatbelt profile uses the sandbox of macOS. It denies what is not listed:
// every network and socket, this machine's files, and the services that could act
// for the command. macOS gives an ordinary user no way to limit memory, processors
// or processes, and none to end a process that leaves its group.

const seatbeltProgram = "/usr/bin/sandbox-exec"

// seatbeltFiles are what programs need to start.
var seatbeltFiles = []string{"/usr/bin", "/usr/lib", "/usr/libexec", "/usr/sbin", "/usr/share", "/bin", "/sbin", "/System/Library", "/System/Volumes/Preboot/Cryptexes",
	"/Library/Developer/CommandLineTools", "/Library/Apple/usr", "/private/etc/passwd", "/private/etc/group", "/private/etc/hosts", "/private/etc/localtime",
	"/private/etc/protocols", "/private/etc/services", "/private/etc/ssl", "/private/var/db/timezone", "/private/var/select", "/private/var/db/xcode_select_link", "/private/var/db/dyld"}

// seatbeltArgv runs command with a profile in which write and read are the only
// directories besides seatbeltFiles.
func seatbeltArgv(write, read, command []string) []string {
	a := []string{seatbeltProgram}
	var rules strings.Builder
	rules.WriteString(`(version 1)
(deny default)
(allow process-fork)
(allow signal process-info* (target same-sandbox))
(allow sysctl-read)
(allow file-read* file-write-data file-ioctl (literal "/dev/null") (literal "/dev/zero") (literal "/dev/random") (literal "/dev/urandom") (subpath "/dev/fd"))
(allow file-read* (literal "/"))
(allow file-read-metadata (literal "/etc") (literal "/tmp") (literal "/var"))
`)
	n := 0
	allow := func(what string, paths []string) {
		for _, path := range paths {
			if real, err := filepath.EvalSymlinks(path); err == nil {
				path = real // the kernel compares real paths
			}
			name := "P" + strconv.Itoa(n)
			n++
			a = append(a, "-D", name+"="+path) // a value, so nothing in it is a rule
			rules.WriteString("(allow " + what + " (subpath (param \"" + name + "\")))\n")
			// The way there can be looked up, but not read.
			rules.WriteString("(allow file-read-metadata (path-ancestors (param \"" + name + "\")))\n")
		}
	}
	allow("file-read* process-exec file-map-executable", append(append([]string{}, seatbeltFiles...), read...))
	allow("file-read* file-write* process-exec file-map-executable", write)
	return append(append(a, "-p", rules.String()), command...)
}
