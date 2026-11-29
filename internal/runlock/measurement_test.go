package runlock

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestMeasurementMarkerExcludesWriters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "locks", "control.lock")
	l, e := Acquire(path)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Release()
	if e = l.BeginMeasurement(); e != nil {
		t.Fatal(e)
	}
	if _, e = Acquire(path); !errors.Is(e, ErrBusy) {
		t.Fatal(e)
	}
	if e = l.EndMeasurement(); e != nil {
		t.Fatal(e)
	}
	if e = l.Release(); e != nil {
		t.Fatal(e)
	}
	l, e = Acquire(path)
	if e != nil {
		t.Fatal(e)
	}
	if e = l.BeginMeasurement(); e != nil {
		t.Fatal(e)
	}
	if e = l.Release(); e != nil {
		t.Fatal(e)
	} // simulate process exit retaining marker
	if _, e = Acquire(path); !errors.Is(e, ErrMeasurementPending) {
		t.Fatal(e)
	}
	if e = l.EndMeasurement(); !errors.Is(e, ErrMeasurementPending) {
		t.Fatal(e)
	}
}
func TestMeasurementMarkerForeignShape(t *testing.T) {
	for _, shape := range []string{"file", "symlink", "directory"} {
		t.Run(shape, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "locks", "control.lock")
			l, e := Acquire(path)
			if e != nil {
				t.Fatal(e)
			}
			if e = l.Release(); e != nil {
				t.Fatal(e)
			}
			m := measurementPath(path)
			switch shape {
			case "file":
				e = os.WriteFile(m, []byte("corrupt"), 0600)
			case "symlink":
				e = os.Symlink("missing", m)
			case "directory":
				e = os.Mkdir(m, 0700)
			}
			if e != nil {
				t.Fatal(e)
			}
			if _, e = Acquire(path); !errors.Is(e, ErrMeasurementPending) {
				t.Fatal(e)
			}
		})
	}
}

func TestMeasurementOrphanArtifactsExcludeWriters(t *testing.T) {
	for _, name := range []string{MeasurementRuleName, MeasurementSessionName, MeasurementPilotName} {
		for _, kind := range []string{"file", "symlink", "dir"} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				root := t.TempDir()
				path := filepath.Join(root, "locks", "control.lock")
				artifact := filepath.Join(root, name)
				var e error
				switch kind {
				case "file":
					e = os.WriteFile(artifact, []byte("corrupt"), 0600)
				case "symlink":
					e = os.Symlink("missing", artifact)
				case "dir":
					e = os.Mkdir(artifact, 0700)
				}
				if e != nil {
					t.Fatal(e)
				}
				if _, e = Acquire(path); !errors.Is(e, ErrMeasurementPending) {
					t.Fatal(e)
				}
				if _, e = os.Lstat(artifact); e != nil {
					t.Fatal("orphan removed", e)
				}
				if _, e = os.Lstat(measurementPath(path)); !errors.Is(e, os.ErrNotExist) {
					t.Fatal("marker created", e)
				}
			})
		}
	}
}
