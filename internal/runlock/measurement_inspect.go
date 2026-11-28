package runlock

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// MeasurementMarkerState describes observation only, never grants a writer lease.
type MeasurementMarkerState string

const (
	MarkerAbsent  MeasurementMarkerState = "absent"
	MarkerPresent MeasurementMarkerState = "present"
	MarkerInvalid MeasurementMarkerState = "invalid"
)

func inspectMarker(path string) (MeasurementMarkerState, os.FileInfo) {
	p := measurementPath(path)
	i, e := os.Lstat(p)
	if errors.Is(e, os.ErrNotExist) {
		return MarkerAbsent, nil
	}
	if e != nil || !i.Mode().IsRegular() || i.Mode().Perm() != 0600 {
		return MarkerInvalid, nil
	}
	raw, e := systemio.ReadStableRegular(p, 128, true, false)
	if e != nil || string(raw) != measurementMarker {
		return MarkerInvalid, nil
	}
	after, e := os.Lstat(p)
	if e != nil || !sameInspectionFile(i, after) {
		return MarkerInvalid, nil
	}
	return MarkerPresent, after
}
func sameInspectionFile(a, b os.FileInfo) bool {
	return a != nil && b != nil && os.SameFile(a, b) && a.Mode() == b.Mode() && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

// InspectMeasurement holds a shared nonblocking flock on an EXISTING private
// lock file. It never creates/truncates a file, returns a writer Lock, or
// removes a marker. The trusted callback is read-only. All writers using the
// same inode are excluded, not independent firmware or privileged processes.
// Parent paths must be trusted. Invalid or changed evidence fails closed.
func InspectMeasurement(path string, inspect func(MeasurementMarkerState) error) error {
	if inspect == nil || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return ErrMeasurementPending
	}
	dir, e := os.Lstat(filepath.Dir(path))
	if e != nil || !dir.IsDir() || dir.Mode().Perm() != 0700 {
		return ErrMeasurementPending
	}
	i, e := os.Lstat(path)
	if e != nil || !i.Mode().IsRegular() || i.Mode().Perm() != 0600 {
		return ErrMeasurementPending
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return ErrMeasurementPending
	}
	defer f.Close()
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); e != nil {
		if errors.Is(e, syscall.EWOULDBLOCK) || errors.Is(e, syscall.EAGAIN) {
			return ErrBusy
		}
		return e
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	locked, e := f.Stat()
	if e != nil || !sameInspectionFile(i, locked) {
		return ErrMeasurementPending
	}
	current, e := os.Lstat(path)
	if e != nil || !sameInspectionFile(locked, current) {
		return ErrMeasurementPending
	}
	state, marker := inspectMarker(path)
	if e = inspect(state); e != nil {
		return e
	}
	final, after := inspectMarker(path)
	if state != final || state == MarkerPresent && !sameInspectionFile(marker, after) {
		return ErrMeasurementPending
	}
	// Invalid markers cannot establish a stable identity and can never yield
	// a usable inspection. The callback may classify them as blocked internally.
	if state == MarkerInvalid {
		return ErrMeasurementPending
	}
	current, e = os.Lstat(path)
	if e != nil || !sameInspectionFile(locked, current) {
		return ErrMeasurementPending
	}
	return nil
}
