package release

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallUpdateRollback(t *testing.T) {
	root := filepath.Join(t.TempDir(), "nexus")
	b1 := makeBundle(t, Manifest{Name: "Merlin-Nexus", Version: "0.3.0-dev", Commit: "111111111111", Built: "2026-09-22T12:00:00Z", Platform: "linux/arm64"}, []byte("binary-one"), false, "")
	b2 := makeBundle(t, Manifest{Name: "Merlin-Nexus", Version: "0.3.1-dev", Commit: "222222222222", Built: "2026-09-22T12:01:00Z", Platform: "linux/arm64"}, []byte("binary-two"), false, "")

	first, err := Install(root, b1)
	if err != nil {
		t.Fatalf("Install() error = %v", err)
	}
	if !first.Activated || first.Current != "releases/0.3.0-dev-111111111111" || first.Previous != "" {
		t.Fatalf("first install = %+v", first)
	}

	status, err := GetStatus(root)
	if err != nil {
		t.Fatalf("GetStatus() after install: %v", err)
	}
	if !status.Installed || status.Current == nil || status.Current.Manifest.Version != "0.3.0-dev" || status.Previous != nil {
		t.Fatalf("status after install = %+v", status)
	}

	up, err := Update(root, b2)
	if err != nil {
		t.Fatalf("Update() error = %v", err)
	}
	if !up.Activated || up.Current != "releases/0.3.1-dev-222222222222" || up.Previous != "releases/0.3.0-dev-111111111111" {
		t.Fatalf("update = %+v", up)
	}

	status, err = GetStatus(root)
	if err != nil {
		t.Fatalf("GetStatus() after update: %v", err)
	}
	if status.Current == nil || status.Previous == nil || status.Current.Manifest.Version != "0.3.1-dev" || status.Previous.Manifest.Version != "0.3.0-dev" {
		t.Fatalf("status after update = %+v", status)
	}

	rb, err := Rollback(root)
	if err != nil {
		t.Fatalf("Rollback() error = %v", err)
	}
	if rb.Current != "releases/0.3.0-dev-111111111111" || rb.Previous != "releases/0.3.1-dev-222222222222" {
		t.Fatalf("rollback = %+v", rb)
	}

	status, err = GetStatus(root)
	if err != nil {
		t.Fatalf("GetStatus() after rollback: %v", err)
	}
	if status.Current == nil || status.Previous == nil || status.Current.Manifest.Version != "0.3.0-dev" || status.Previous.Manifest.Version != "0.3.1-dev" {
		t.Fatalf("status after rollback = %+v", status)
	}
}

func TestInstallSameBundleIsIdempotent(t *testing.T) {
	root := filepath.Join(t.TempDir(), "nexus")
	bundle := makeBundle(t, Manifest{Name: "Merlin-Nexus", Version: "0.3.0-dev", Commit: "abcdefabcdef", Built: "2026-09-22T12:00:00Z", Platform: "linux/arm64"}, []byte("binary"), false, "")

	if _, err := Install(root, bundle); err != nil {
		t.Fatalf("first Install() error = %v", err)
	}
	got, err := Install(root, bundle)
	if err != nil {
		t.Fatalf("second Install() error = %v", err)
	}
	if got.Activated || !got.Reused {
		t.Fatalf("second install = %+v", got)
	}
}

func TestUpdateRequiresInstalledRelease(t *testing.T) {
	root := filepath.Join(t.TempDir(), "nexus")
	bundle := makeBundle(t, Manifest{Name: "Merlin-Nexus", Version: "0.3.0-dev", Commit: "abcdefabcdef", Built: "2026-09-22T12:00:00Z", Platform: "linux/arm64"}, []byte("binary"), false, "")
	if _, err := Update(root, bundle); err == nil || !strings.Contains(err.Error(), "use install") {
		t.Fatalf("Update() error = %v, want first-install refusal", err)
	}
}

func TestChecksumMismatchRefusesInstall(t *testing.T) {
	root := filepath.Join(t.TempDir(), "nexus")
	bundle := makeBundle(t, Manifest{Name: "Merlin-Nexus", Version: "0.3.0-dev", Commit: "abcdefabcdef", Built: "2026-09-22T12:00:00Z", Platform: "linux/arm64"}, []byte("binary"), true, "")
	if _, err := Install(root, bundle); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("Install() error = %v, want checksum mismatch", err)
	}
	status, err := GetStatus(root)
	if err != nil {
		t.Fatalf("GetStatus() error = %v", err)
	}
	if status.Installed {
		t.Fatalf("invalid bundle activated: %+v", status)
	}
}

func TestUnexpectedBundleEntryRefused(t *testing.T) {
	root := filepath.Join(t.TempDir(), "nexus")
	bundle := makeBundle(t, Manifest{Name: "Merlin-Nexus", Version: "0.3.0-dev", Commit: "abcdefabcdef", Built: "2026-09-22T12:00:00Z", Platform: "linux/arm64"}, []byte("binary"), false, "../escape")
	if _, err := Install(root, bundle); err == nil || !strings.Contains(err.Error(), "unexpected bundle entry") {
		t.Fatalf("Install() error = %v, want unexpected-entry refusal", err)
	}
}

func TestRollbackRequiresPrevious(t *testing.T) {
	root := filepath.Join(t.TempDir(), "nexus")
	bundle := makeBundle(t, Manifest{Name: "Merlin-Nexus", Version: "0.3.0-dev", Commit: "abcdefabcdef", Built: "2026-09-22T12:00:00Z", Platform: "linux/arm64"}, []byte("binary"), false, "")
	if _, err := Install(root, bundle); err != nil {
		t.Fatalf("Install() error = %v", err)
	}
	if _, err := Rollback(root); err == nil || !strings.Contains(err.Error(), "no previous release") {
		t.Fatalf("Rollback() error = %v, want no-previous refusal", err)
	}
}

func makeBundle(t *testing.T, manifest Manifest, binary []byte, badChecksum bool, extraName string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "release.tar.gz")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)

	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(binary)
	digest := hex.EncodeToString(sum[:])
	if badChecksum {
		digest = strings.Repeat("0", 64)
	}
	checksum := []byte(digest + "  nexus\n")

	addTarFile(t, tw, "nexus", binary, 0o755)
	addTarFile(t, tw, "nexus.sha256", checksum, 0o644)
	addTarFile(t, tw, "manifest.json", manifestBytes, 0o644)
	if extraName != "" {
		addTarFile(t, tw, extraName, []byte("nope"), 0o644)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func addTarFile(t *testing.T, tw *tar.Writer, name string, data []byte, mode int64) {
	t.Helper()
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(data); err != nil {
		t.Fatal(err)
	}
}
