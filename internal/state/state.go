package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Allukardh/Merlin-Nexus/internal/decision"
)

const (
	SchemaVersion = 1
	DefaultPath   = "/tmp/nexus/state.json"
)

type OwnedRule struct {
	Priority int    `json:"priority"`
	IP       string `json:"ip"`
	Table    string `json:"table"`
}

type Runtime struct {
	Schema     int                       `json:"schema"`
	Devices    map[string]decision.State `json:"devices,omitempty"`
	OwnedRules map[string]OwnedRule      `json:"owned_rules,omitempty"`
}

func Empty() Runtime {
	return Runtime{
		Schema:     SchemaVersion,
		Devices:    map[string]decision.State{},
		OwnedRules: map[string]OwnedRule{},
	}
}

func Load(path string) (Runtime, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Empty(), nil
	}
	if err != nil {
		return Runtime{}, err
	}
	var rt Runtime
	if err := json.Unmarshal(b, &rt); err != nil {
		return Runtime{}, fmt.Errorf("decode runtime state: %w", err)
	}
	if rt.Schema != SchemaVersion {
		return Runtime{}, fmt.Errorf("unsupported runtime state schema %d", rt.Schema)
	}
	if rt.Devices == nil {
		rt.Devices = map[string]decision.State{}
	}
	if rt.OwnedRules == nil {
		rt.OwnedRules = map[string]OwnedRule{}
	}
	return rt, nil
}

func Save(path string, rt Runtime) error {
	rt.Schema = SchemaVersion
	if rt.Devices == nil {
		rt.Devices = map[string]decision.State{}
	}
	if rt.OwnedRules == nil {
		rt.OwnedRules = map[string]OwnedRule{}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(rt, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')

	tmp, err := os.CreateTemp(filepath.Dir(path), ".state-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func Remove(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
