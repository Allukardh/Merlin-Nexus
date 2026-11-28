package measureproof

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

func TestSessionTransitions(t *testing.T) {
	for _, iface := range []string{"ppp0", "wgc1"} {
		root, p, _ := lockedFixture(t, iface, "google")
		s := sessionFile{root}
		r := sessionRecord{p.rules.r.boot, p.c, sessionReady}
		started := r
		started.phase = sessionSocketStarted
		finished := r
		finished.phase = sessionSocketFinished
		if s.replace(nil, &finished) == nil {
			t.Fatal("skipped ready")
		}
		if e := s.replace(nil, &r); e != nil {
			t.Fatal(e)
		}
		if s.replace(&r, &finished) == nil || s.replace(nil, &r) == nil {
			t.Fatal("skipped or replaced receipt")
		}
		if e := s.replace(&r, &started); e != nil {
			t.Fatal(e)
		}
		if s.replace(&started, nil) == nil || s.replace(&started, &r) == nil {
			t.Fatal("uncertain receipt cleared")
		}
		if e := s.replace(&started, &finished); e != nil {
			t.Fatal(e)
		}
		if got, e := s.load(); e != nil || got == nil || *got != finished {
			t.Fatal(got, e)
		}
		if e := s.replace(&finished, nil); e != nil {
			t.Fatal(e)
		}
		if got, e := s.load(); got != nil || e != nil {
			t.Fatal(got, e)
		}
	}
}
func TestSessionMalformed(t *testing.T) {
	root, p, _ := lockedFixture(t, "wgc1", "google")
	s := sessionFile{root}
	r := sessionRecord{p.rules.r.boot, p.c, sessionReady}
	for _, raw := range []string{encodeSession(r) + "extra", strings.Replace(encodeSession(r), "\n1\n", "\n01\n", 1), strings.Repeat("x", 513)} {
		if e := os.WriteFile(s.path(), []byte(raw), 0600); e != nil {
			t.Fatal(e)
		}
		if _, e := s.load(); e == nil || s.replace(nil, &r) == nil {
			t.Fatal("invalid receipt accepted")
		}
	}
	if e := os.Remove(s.path()); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("missing", s.path()); e != nil {
		t.Fatal(e)
	}
	if _, e := s.load(); e == nil {
		t.Fatal("symlink accepted")
	}
}
func TestLockedSessionEvidence(t *testing.T) {
	for _, iface := range []string{"ppp0", "wgc1"} {
		for _, fault := range []string{"", "prepare", "close", "receipt-write"} {
			t.Run(iface+"/"+fault, func(t *testing.T) {
				root, p, s := lockedFixture(t, iface, "google")
				file := sessionFile{root}
				s.fault = fault
				open := func() (cellSocket, error) {
					r, e := file.load()
					if e != nil || r == nil || *r != (sessionRecord{p.rules.r.boot, p.c, sessionSocketStarted}) {
						t.Fatal(r, e)
					}
					if fault == "receipt-write" {
						if e := os.WriteFile(file.path(), []byte("bad"), 0600); e != nil {
							t.Fatal(e)
						}
					}
					return s, nil
				}
				b, e := runLockedCycle(context.Background(), root, iface, "google", p, open, cycleTestClock())
				uncertain := fault == "close" || fault == "receipt-write"
				if b.valid != (fault == "") || errors.Is(e, errCycleUncertain) != uncertain {
					t.Fatal(b.valid, e)
				}
				r, x := file.load()
				if fault == "receipt-write" {
					if x == nil {
						t.Fatal("corruption hidden")
					}
				} else if fault == "close" {
					if x != nil || r == nil || r.phase != sessionSocketStarted {
						t.Fatal(r, x)
					}
				} else if x != nil || r != nil {
					t.Fatal(r, x)
				}
				if uncertain {
					if _, e := runlock.Acquire(filepath.Join(root, "locks", "control.lock")); !errors.Is(e, runlock.ErrMeasurementPending) {
						t.Fatal(e)
					}
					if iface != "ppp0" && p.rules.shape != shapeBoth {
						t.Fatal("protection removed")
					}
				}
			})
		}
	}
}
func TestPendingSessionEvidence(t *testing.T) {
	for _, iface := range []string{"ppp0", "wgc1"} {
		for _, phase := range []sessionPhase{sessionReady, sessionSocketStarted, sessionSocketFinished} {
			root, p, _ := lockedFixture(t, iface, "google")
			path := filepath.Join(root, "locks", "control.lock")
			l, e := runlock.Acquire(path)
			if e != nil {
				t.Fatal(e)
			}
			if e = l.BeginMeasurement(); e != nil {
				t.Fatal(e)
			}
			s := sessionFile{root}
			r := sessionRecord{p.rules.r.boot, p.c, sessionReady}
			if e = s.replace(nil, &r); e != nil {
				t.Fatal(e)
			}
			if iface != "ppp0" {
				if e = stageRules(context.Background(), p, ruleFile{root}, p.rules.r); e != nil {
					t.Fatal(e)
				}
			}
			for r.phase < phase {
				next := r
				next.phase++
				if e = s.replace(&r, &next); e != nil {
					t.Fatal(e)
				}
				r = next
			}
			if e = l.Release(); e != nil {
				t.Fatal(e)
			}
			n := len(p.rules.ops)
			report, e := inspectPending(context.Background(), root, p)
			if e != nil || report.session != phase || len(p.rules.ops) != n {
				t.Fatal(report, e)
			}
			if _, e = runlock.Acquire(path); !errors.Is(e, runlock.ErrMeasurementPending) {
				t.Fatal(e)
			}
			r.boot = "12345678-1234-1234-1234-123456789abd"
			if e = os.WriteFile(s.path(), []byte(encodeSession(r)), 0600); e != nil {
				t.Fatal(e)
			}
			report, e = inspectPending(context.Background(), root, p)
			if e == nil || report.class != pendingInvalid {
				t.Fatal(report, e)
			}
		}
	}
}
