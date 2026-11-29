package runlock

import (
	"errors"
	"os"
	"path/filepath"
)

var ErrMeasurementPending = errors.New("unfinished Nexus measurement; explicit inspection required")

func measurementPath(path string) string { return path + ".measurement" }

const measurementMarker = "nexus-measurement-v1\n"

const MeasurementRuleName = "measurement-r4.record"
const MeasurementSessionName = "measurement-r4.session"
const MeasurementPilotName = "measurement-r4.pilot"

// Check all artifacts under the canonical Nexus lock layout, not just the
// marker. Absence of the marker cannot override orphan recovery evidence.
// Alternative arbitrary lock paths have no associated measurement directory.
func measurementPending(path string) bool {
	paths := []string{measurementPath(path)}
	clean := filepath.Clean(path)
	if filepath.Base(clean) == "control.lock" && filepath.Base(filepath.Dir(clean)) == "locks" {
		root := filepath.Dir(filepath.Dir(clean))
		paths = append(paths, filepath.Join(root, MeasurementRuleName), filepath.Join(root, MeasurementSessionName), filepath.Join(root, MeasurementPilotName))
	}
	for _, p := range paths {
		if _, e := os.Lstat(p); !errors.Is(e, os.ErrNotExist) {
			return true
		}
	}
	return false
}

func syncMeasurementDir(path string) error {
	d, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}

// BeginMeasurement is called by the private measurement coordinator while
// holding the SAME lock as controller writers, before any rule or socket.
// On uncertain write completion the marker is deliberately not removed.
func (l *Lock) BeginMeasurement() error {
	if l == nil || l.file == nil || l.measurement != nil {
		return ErrMeasurementPending
	}
	path := measurementPath(l.file.Name())
	dir, e := os.Lstat(filepath.Dir(path))
	if e != nil || !dir.IsDir() || dir.Mode().Perm() != 0700 {
		return ErrMeasurementPending
	}
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return ErrMeasurementPending
	}
	defer f.Close()
	if _, e = f.WriteString(measurementMarker); e != nil {
		return ErrMeasurementPending
	}
	if e = f.Sync(); e != nil {
		return ErrMeasurementPending
	}
	info, e := f.Stat()
	if e != nil {
		return ErrMeasurementPending
	}
	if e = f.Close(); e != nil {
		return ErrMeasurementPending
	}
	if e = syncMeasurementDir(path); e != nil {
		return ErrMeasurementPending
	}
	l.measurement = info
	return nil
}

// EndMeasurement is only for this lock instance after verified closure and
// rollback. There is no adoption or clearing of a previous process marker.
func (l *Lock) EndMeasurement() error {
	if l == nil || l.file == nil || l.measurement == nil {
		return ErrMeasurementPending
	}
	path := measurementPath(l.file.Name())
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || !os.SameFile(info, l.measurement) || info.Size() != l.measurement.Size() || !info.ModTime().Equal(l.measurement.ModTime()) {
		return ErrMeasurementPending
	}
	if e = os.Remove(path); e != nil {
		return ErrMeasurementPending
	}
	l.measurement = nil
	if e = syncMeasurementDir(path); e != nil {
		return ErrMeasurementPending
	}
	return nil
}
