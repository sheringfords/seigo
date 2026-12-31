package server

import (
	"errors"
	"fmt"

	"github.com/sheringfords/seigo/internal/alert"
	"github.com/sheringfords/seigo/internal/diskspace"
)

// diskLevel says how the room on the disk of the state directory is. A full disk stops
// every write to a SQLite store, also the record of what a target answered. The run of
// that call then ends UNCERTAIN.
type diskLevel int32

const (
	diskFine    diskLevel = iota
	diskLow               // less than MinFreeDisk: somebody has to act
	diskFull              // almost nothing is left, and the store of this server is there
	diskUnknown           // it was asked for and cannot be read
)

// fullDiskPart is the part of MinFreeDisk below which a server with SQLite is unhealthy.
const fullDiskPart = 8

// disk looks at the disk of the state directory. That is the disk of a SQLite store.
// Nobody but the operator of a PostgreSQL server can see its disk.
func (s *Server) disk() (diskspace.Space, diskLevel, error) {
	if s.minFreeDisk == 0 || s.stateDir == "" {
		return diskspace.Space{}, diskFine, diskspace.ErrUnknown
	}
	space, err := s.diskSpace(s.stateDir)
	switch {
	case errors.Is(err, diskspace.ErrUnknown):
		return space, diskFine, err
	case err != nil:
		return space, diskUnknown, err
	case space.Free < s.minFreeDisk/fullDiskPart && s.backendKind != "postgres":
		return space, diskFull, nil
	case space.Free < s.minFreeDisk:
		return space, diskLow, nil
	}
	return space, diskFine, nil
}

// watchDisk logs each change of the level once, and sends an alert when it gets worse.
func (s *Server) watchDisk() {
	space, level, err := s.disk()
	before := diskLevel(s.diskSaid.Load())
	if level == diskFine && (before == diskLow || before == diskFull) && space.Free < s.minFreeDisk+s.minFreeDisk/10 {
		return // around the limit: not an alert for each file that comes and goes
	}
	if level == before {
		return
	}
	s.diskSaid.Store(int32(level))
	switch level {
	case diskUnknown:
		s.log.Warn("the free space of the state directory cannot be read", "error", err)
	case diskFine:
		s.log.Info("the disk of the state directory has enough free space", "free_bytes", space.Free)
	default:
		s.log.Error("the disk of the state directory is almost full", "free_bytes", space.Free, "size_bytes", space.Total, "wanted_bytes", s.minFreeDisk)
		if before != diskFull {
			s.notifier.Emit(alert.Payload{Event: "disk_low", Detail: fmt.Sprintf("the disk of the state directory has %d MiB free, and %d MiB are wanted", space.Free>>20, s.minFreeDisk>>20)})
		}
	}
}
