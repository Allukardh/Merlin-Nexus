package runlock

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAcquireBlocksSecondHolderAndReleases(t *testing.T) {
	path := filepath.Join(t.TempDir(), "locks", "control.lock")
	one, err := Acquire(path)
	if err != nil {
		t.Fatalf("Acquire(first) error = %v", err)
	}
	defer one.Release()

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(lock) error = %v", err)
	}
	if strings.TrimSpace(string(b)) == "" {
		t.Fatal("lock metadata is empty")
	}

	if _, err := Acquire(path); !errors.Is(err, ErrBusy) {
		t.Fatalf("Acquire(second) error = %v, want ErrBusy", err)
	}

	if err := one.Release(); err != nil {
		t.Fatalf("Release(first) error = %v", err)
	}
	two, err := Acquire(path)
	if err != nil {
		t.Fatalf("Acquire(after release) error = %v", err)
	}
	if err := two.Release(); err != nil {
		t.Fatalf("Release(second) error = %v", err)
	}
}

func TestAcquireRejectsEmptyPath(t *testing.T) {
	if _, err := Acquire(""); err == nil {
		t.Fatal("Acquire(empty) error = nil, want error")
	}
}
