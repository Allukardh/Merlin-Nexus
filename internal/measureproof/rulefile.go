package measureproof

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// Volatile journal for one diagnostic cell. Caller must hold the shared
// lock and supply a trusted, already existing private directory in RAM.
// This store is not wired into any CLI or general controller recovery.
type ruleFile struct{ dir string }

const ruleFileName = runlock.MeasurementRuleName

func (s ruleFile) path() string { return filepath.Join(s.dir, ruleFileName) }
func (s ruleFile) private() bool {
	if !filepath.IsAbs(s.dir) || filepath.Clean(s.dir) != s.dir {
		return false
	}
	info, e := os.Lstat(s.dir)
	return e == nil && info.IsDir() && info.Mode().Perm() == 0700
}
func encodeRule(r ruleRecord) string {
	return fmt.Sprintf("nexus-r4-rule-v1\n%s\n%s\n%s\n%d\n", r.boot, r.cell.iface, r.cell.target.String(), r.phase)
}
func decodeRule(raw string) (*ruleRecord, error) {
	f := strings.Split(raw, "\n")
	if len(f) != 6 || f[0] != "nexus-r4-rule-v1" || f[5] != "" {
		return nil, errRuleOwnership
	}
	n, e := strconv.ParseUint(f[4], 10, 8)
	if e != nil {
		return nil, errRuleOwnership
	}
	for _, endpoint := range []string{"cloudflare", "google"} {
		c, ok := makeCycleCell(f[2], endpoint)
		if ok && c.target.String() == f[3] {
			r := ruleRecord{f[1], c, rulePhase(n)}
			if r.valid() && encodeRule(r) == raw {
				return &r, nil
			}
		}
	}
	return nil, errRuleOwnership
}
func (s ruleFile) load() (*ruleRecord, error) {
	if !s.private() {
		return nil, errRuleOwnership
	}
	raw, e := systemio.ReadStableRegular(s.path(), 512, true, false)
	if errors.Is(e, os.ErrNotExist) {
		return nil, nil
	}
	if e != nil {
		return nil, errRuleOwnership
	}
	return decodeRule(string(raw))
}
func legalRuleChange(old, next *ruleRecord) bool {
	if old == nil {
		return next != nil && next.valid() && next.phase == ruleBegin
	}
	if !old.valid() {
		return false
	}
	if next == nil {
		return old.phase == ruleRestored
	}
	if !next.valid() || old.boot != next.boot || old.cell != next.cell {
		return false
	}
	switch old.phase {
	case ruleBegin:
		return next.phase == ruleGuardStarted || next.phase == ruleRestored
	case ruleGuardStarted:
		return next.phase == ruleGuardOwned || next.phase == ruleRestored
	case ruleGuardOwned:
		return next.phase == ruleLookupStarted || next.phase == ruleGuardDeleting
	case ruleLookupStarted:
		return next.phase == ruleLookupOwned || next.phase == ruleGuardDeleting
	case ruleLookupOwned:
		return next.phase == ruleLookupDeleting
	case ruleLookupDeleting:
		return next.phase == ruleGuardDeleting
	case ruleGuardDeleting:
		return next.phase == ruleRestored
	}
	return false
}
func (s ruleFile) replace(old, next *ruleRecord) error {
	if !legalRuleChange(old, next) {
		return errRuleOwnership
	}
	current, e := s.load()
	if e != nil || (old == nil) != (current == nil) || old != nil && *old != *current {
		return errRuleOwnership
	}
	if next == nil {
		if e = os.Remove(s.path()); e != nil {
			return e
		}
	} else {
		f, e := os.CreateTemp(s.dir, ".measurement-r4-*")
		if e != nil {
			return e
		}
		defer os.Remove(f.Name())
		defer f.Close()
		if _, e = f.WriteString(encodeRule(*next)); e != nil {
			return e
		}
		if e = f.Sync(); e != nil {
			return e
		}
		if e = f.Close(); e != nil {
			return e
		}
		if e = os.Rename(f.Name(), s.path()); e != nil {
			return e
		}
	}
	dir, e := os.Open(s.dir)
	if e != nil {
		return e
	}
	defer dir.Close()
	return dir.Sync()
}
