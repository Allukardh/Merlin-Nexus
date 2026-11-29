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

// withExistingMeasurementLock never creates or truncates the lock file.
// It is used only by the read-only inspection and specialist recovery paths.
func withExistingMeasurementLock(path string, mode int, fn func(check func() bool) error) (err error) {
	if fn == nil || !filepath.IsAbs(path) || filepath.Clean(path) != path {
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
	defer func() { err = errors.Join(err, f.Close()) }()
	if e = syscall.Flock(int(f.Fd()), mode|syscall.LOCK_NB); e != nil {
		if errors.Is(e, syscall.EWOULDBLOCK) || errors.Is(e, syscall.EAGAIN) {
			return ErrBusy
		}
		return e
	}
	defer func() { err = errors.Join(err, syscall.Flock(int(f.Fd()), syscall.LOCK_UN)) }()
	locked, e := f.Stat()
	if e != nil || !sameInspectionFile(i, locked) {
		return ErrMeasurementPending
	}
	check := func() bool { current, e := os.Lstat(path); return e == nil && sameInspectionFile(locked, current) }
	if !check() {
		return ErrMeasurementPending
	}
	if e = fn(check); e != nil {
		return e
	}
	if !check() {
		return ErrMeasurementPending
	}
	return nil
}

// InspectMeasurement holds a shared nonblocking flock on an existing file.
// No writer lease or marker removal is available to this callback.
func InspectMeasurement(path string, inspect func(MeasurementMarkerState) error) error {
	if inspect == nil {
		return ErrMeasurementPending
	}
	return withExistingMeasurementLock(path, syscall.LOCK_SH, func(_ func() bool) error {
		state, marker := inspectMarker(path)
		if e := inspect(state); e != nil {
			return e
		}
		final, after := inspectMarker(path)
		if state != final || state == MarkerInvalid || state == MarkerPresent && !sameInspectionFile(marker, after) {
			return ErrMeasurementPending
		}
		return nil
	})
}

// MeasurementIdentity is an opaque, process-local observation, not authority
// to mutate rules. It binds a specialist recovery to the observed marker.
type MeasurementIdentity struct {
	path   string
	marker os.FileInfo
}

func ObserveMeasurement(path string, inspect func() error) (out MeasurementIdentity, err error) {
	if inspect == nil {
		return out, ErrMeasurementPending
	}
	err = withExistingMeasurementLock(path, syscall.LOCK_SH, func(_ func() bool) error {
		state, marker := inspectMarker(path)
		if state != MarkerPresent {
			return ErrMeasurementPending
		}
		if e := inspect(); e != nil {
			return e
		}
		state, after := inspectMarker(path)
		if state != MarkerPresent || !sameInspectionFile(marker, after) {
			return ErrMeasurementPending
		}
		out = MeasurementIdentity{path, marker}
		return nil
	})
	if err != nil {
		return MeasurementIdentity{}, err
	}
	return out, nil
}

// RecoverMeasurement holds the existing exclusive lock across the specialist
// callback. It returns no general writer Lock. The callback is trusted to
// prove the exact observed journal, no socket start and native restoration.
// The marker is removed only after success and absence of BOTH journals.
// No adoption of marker-only evidence, no automatic recovery entry.
func RecoverMeasurement(path string, observed MeasurementIdentity, cleanup func() error) error {
	if cleanup == nil || path != observed.path || observed.marker == nil || filepath.Base(path) != "control.lock" || filepath.Base(filepath.Dir(path)) != "locks" {
		return ErrMeasurementPending
	}
	return withExistingMeasurementLock(path, syscall.LOCK_EX, func(check func() bool) error {
		state, marker := inspectMarker(path)
		if state != MarkerPresent || !sameInspectionFile(observed.marker, marker) {
			return ErrMeasurementPending
		}
		root := filepath.Dir(filepath.Dir(path))
		if _, e := os.Lstat(filepath.Join(root, MeasurementPilotName)); !errors.Is(e, os.ErrNotExist) {
			return ErrMeasurementPending
		}
		if _, e := systemio.ReadStableRegular(filepath.Join(root, MeasurementSessionName), 512, true, false); e != nil {
			return ErrMeasurementPending
		}
		if e := cleanup(); e != nil {
			return e
		}
		for _, name := range []string{MeasurementRuleName, MeasurementSessionName, MeasurementPilotName} {
			if _, e := os.Lstat(filepath.Join(root, name)); !errors.Is(e, os.ErrNotExist) {
				return ErrMeasurementPending
			}
		}
		state, after := inspectMarker(path)
		if state != MarkerPresent || !sameInspectionFile(marker, after) {
			return ErrMeasurementPending
		}
		if !check() {
			return ErrMeasurementPending
		}
		if e := os.Remove(measurementPath(path)); e != nil {
			return e
		}
		return syncMeasurementDir(measurementPath(path))
	})
}
