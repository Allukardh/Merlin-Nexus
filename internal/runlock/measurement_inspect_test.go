package runlock

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestInspectMeasurementReadOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "locks", "control.lock")
	if e := InspectMeasurement(path, func(MeasurementMarkerState) error { t.Fatal("missing lock inspected"); return nil }); e == nil {
		t.Fatal("missing lock accepted")
	}
	if _, e := os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("inspection created lock", e)
	}
	l, e := Acquire(path)
	if e != nil {
		t.Fatal(e)
	}
	if e = l.BeginMeasurement(); e != nil {
		t.Fatal(e)
	}
	if e = InspectMeasurement(path, func(MeasurementMarkerState) error { t.Fatal("writer active"); return nil }); !errors.Is(e, ErrBusy) {
		t.Fatal(e)
	}
	if e = l.Release(); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if e = InspectMeasurement(path, func(state MeasurementMarkerState) error {
		if state != MarkerPresent {
			t.Fatal(state)
		}
		if _, e := Acquire(path); !errors.Is(e, ErrBusy) {
			t.Fatal(e)
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	after, e := os.ReadFile(path)
	if e != nil || string(raw) != string(after) {
		t.Fatal("metadata changed", e)
	}
	if _, e := Acquire(path); !errors.Is(e, ErrMeasurementPending) {
		t.Fatal("marker released", e)
	}
}
func TestInspectMeasurementChanges(t *testing.T) {
	for _, kind := range []string{"corrupt", "symlink", "disappears", "replaced", "created"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "locks", "control.lock")
			l, e := Acquire(path)
			if e != nil {
				t.Fatal(e)
			}
			if kind == "disappears" || kind == "replaced" {
				if e = l.BeginMeasurement(); e != nil {
					t.Fatal(e)
				}
			}
			if e = l.Release(); e != nil {
				t.Fatal(e)
			}
			m := measurementPath(path)
			switch kind {
			case "corrupt":
				if e = os.WriteFile(m, []byte("bad"), 0600); e != nil {
					t.Fatal(e)
				}
			case "symlink":
				if e = os.Symlink("missing", m); e != nil {
					t.Fatal(e)
				}
			}
			e = InspectMeasurement(path, func(state MeasurementMarkerState) error {
				switch kind {
				case "corrupt", "symlink":
					if state != MarkerInvalid {
						t.Fatal(state)
					}
				case "disappears":
					return os.Remove(m)
				case "replaced":
					if e := os.Rename(m, m+".old"); e != nil {
						return e
					}
					return os.WriteFile(m, []byte(measurementMarker), 0600)
				case "created":
					return os.WriteFile(m, []byte(measurementMarker), 0600)
				}
				return nil
			})
			if !errors.Is(e, ErrMeasurementPending) {
				t.Fatal(e)
			}
		})
	}
}
