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

// Separate from rule ownership: WAN has no rule journal, and a confirmed
// lookup does not establish whether a socket was opened or closed. The
// marker is created before this receipt and removed after this receipt.
// Caller must hold the same exclusive control lock. Never infer packet
// drain from a descriptor-close receipt.
type sessionPhase uint8

const (
	sessionReady sessionPhase = iota + 1
	sessionSocketStarted
	sessionSocketFinished
)

type sessionRecord struct {
	boot  string
	cell  cycleCell
	phase sessionPhase
}

func (r sessionRecord) valid() bool {
	return validBootID(r.boot) && validSocketCell(r.cell) && r.phase >= sessionReady && r.phase <= sessionSocketFinished
}

const sessionFileName = runlock.MeasurementSessionName

type sessionFile struct{ dir string }

func (s sessionFile) path() string { return filepath.Join(s.dir, sessionFileName) }
func encodeSession(r sessionRecord) string {
	return fmt.Sprintf("nexus-r4-session-v1\n%s\n%s\n%s\n%d\n", r.boot, r.cell.iface, r.cell.target.String(), r.phase)
}
func decodeSession(raw string) (*sessionRecord, error) {
	f := strings.Split(raw, "\n")
	if len(f) != 6 || f[0] != "nexus-r4-session-v1" || f[5] != "" {
		return nil, errRuleOwnership
	}
	n, e := strconv.ParseUint(f[4], 10, 8)
	if e != nil {
		return nil, errRuleOwnership
	}
	for _, endpoint := range []string{"cloudflare", "google"} {
		c, ok := makeCycleCell(f[2], endpoint)
		if ok && c.target.String() == f[3] {
			r := sessionRecord{f[1], c, sessionPhase(n)}
			if r.valid() && encodeSession(r) == raw {
				return &r, nil
			}
		}
	}
	return nil, errRuleOwnership
}
func (s sessionFile) load() (*sessionRecord, error) {
	if !(ruleFile{s.dir}).private() {
		return nil, errRuleOwnership
	}
	raw, e := systemio.ReadStableRegular(s.path(), 512, true, false)
	if errors.Is(e, os.ErrNotExist) {
		return nil, nil
	}
	if e != nil {
		return nil, errRuleOwnership
	}
	return decodeSession(string(raw))
}
func sameSession(a, b *sessionRecord) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}
func legalSessionChange(old, next *sessionRecord) bool {
	if old == nil {
		return next != nil && next.valid() && next.phase == sessionReady
	}
	if !old.valid() {
		return false
	}
	if next == nil {
		return old.phase == sessionReady || old.phase == sessionSocketFinished
	}
	return next.valid() && old.boot == next.boot && old.cell == next.cell && next.phase == old.phase+1
}
func (s sessionFile) replace(old, next *sessionRecord) error {
	if !legalSessionChange(old, next) {
		return errRuleOwnership
	}
	current, e := s.load()
	if e != nil || !sameSession(old, current) {
		return errRuleOwnership
	}
	if next == nil {
		if e = os.Remove(s.path()); e != nil {
			return e
		}
	} else {
		f, e := os.CreateTemp(s.dir, ".measurement-session-*")
		if e != nil {
			return e
		}
		defer os.Remove(f.Name())
		defer f.Close()
		if _, e = f.WriteString(encodeSession(*next)); e != nil {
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
	d, e := os.Open(s.dir)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
