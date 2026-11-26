package state

import (
	"path/filepath"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/decision"
)

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	want := Empty()
	want.Devices["192.0.2.44"] = decision.State{LastSwitchUnix: 123, WANBadVPNRuns: 2}
	want.OwnedRules["192.0.2.44"] = OwnedRule{Priority: 9123, IP: "192.0.2.44", Table: "wgc2"}

	if err := Save(path, want); err != nil {
		t.Fatalf("Save() error = %v", err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got.Schema != SchemaVersion || got.Devices["192.0.2.44"].WANBadVPNRuns != 2 || got.OwnedRules["192.0.2.44"].Table != "wgc2" {
		t.Fatalf("Load() = %+v", got)
	}
}

func TestLoadMissingIsEmpty(t *testing.T) {
	got, err := Load(filepath.Join(t.TempDir(), "missing.json"))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got.Schema != SchemaVersion || len(got.Devices) != 0 || len(got.OwnedRules) != 0 {
		t.Fatalf("Load() = %+v", got)
	}
}
