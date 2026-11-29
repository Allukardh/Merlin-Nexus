package measureproof

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"
)

type temporalPilotPort struct {
	*pilotSessionFixture
	now *time.Time
	delayAfterRead int
	delayProof bool
	delayed bool
}

func (p *temporalPilotPort) Run(ctx context.Context, name string, args ...string) (string, error) {
	out, err := p.pilotFake.Run(ctx, name, args...)
	if !p.delayed && p.delayAfterRead > 0 && p.egressReads == p.delayAfterRead {
		*p.now = p.now.Add(MaxEnvironmentAge + time.Second)
		p.delayed = true
	}
	return out, err
}

func (p *temporalPilotPort) provePilotRetirement(ctx context.Context, b pilotSessionBaseline, evidence pilotEgressEvidence) error {
	err := p.pilotSessionFixture.provePilotRetirement(ctx, b, evidence)
	if p.delayProof {
		*p.now = p.now.Add(MaxEnvironmentAge + time.Second)
	}
	return err
}

type temporalPilotLedger struct {
	pilotLedger
	onDeleteIntent func()
}

func (j temporalPilotLedger) replace(old, next *pilotRecord) error {
	err := j.pilotLedger.replace(old, next)
	if err == nil && next.phase == pilotConnectDeleting && j.onDeleteIntent != nil {
		j.onDeleteIntent()
	}
	return err
}

func TestGuardedPilotTemporalBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name string
		delayRead int
		delayProof, delayIntent, disappearance bool
		phase pilotPhase
		admitted, retired bool
	}{
		{"before_admission_observation_expired", 1, false, false, false, pilotRetained, false, true},
		{"after_admission_write_observation_expired", 2, false, false, false, pilotConnectPossible, false, false},
		{"retirement_snapshot_expired", 3, false, false, false, pilotConnectPossible, true, false},
		{"retirement_proof_elapsed", 0, true, false, false, pilotConnectPossible, true, false},
		{"delete_intent_elapsed", 0, false, true, false, pilotConnectDeleting, true, false},
		{"lookup_disappeared_after_intent", 0, false, false, true, pilotConnectDeleting, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, fake, record := pilotLedgerFixture(t)
			now := time.Unix(100, 0)
			base := pilotSessionBaseline{record, netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), 7, now}
			port := &temporalPilotPort{pilotSessionFixture: &pilotSessionFixture{pilotFake: fake, copy: base}, now: &now, delayAfterRead: tc.delayRead, delayProof: tc.delayProof}
			j := temporalPilotLedger{pilotLedger: f, onDeleteIntent: func() {
				if tc.delayIntent {
					now = now.Add(MaxEnvironmentAge + time.Second)
				}
				if tc.disappearance {
					fake.shape = pilotGuardPair
				}
			}}
			connects := 0
			got, err := runGuardedPilot(context.Background(), port, j, base, func() time.Time { return now }, func(_ context.Context, admit func(socketIdentity) error) error {
				if err := admit(port.socket()); err != nil {
					return err
				}
				connects++
				return nil
			})
			wantErr := errPilotRetire
			if tc.retired {
				wantErr = errPilotAdmission
			}
			saved, loadErr := f.load()
			if !errors.Is(err, wantErr) || got != (pilotSessionResult{tc.admitted, tc.retired}) || loadErr != nil || saved == nil || saved.phase != tc.phase ||
				(connects == 1) != tc.admitted || connects > 1 || slices.Contains(fake.ops, pilotDeleteLookup) != tc.retired {
				t.Fatal(got, err, saved, loadErr, connects, fake.ops)
			}
		})
	}
}

func TestPostAdmissionRetireRequiresSessionCheck(t *testing.T) {
	f, fake, record := pilotLedgerFixture(t)
	ctx := context.Background()
	if err := stagePilot(ctx, fake, f, record); err != nil {
		t.Fatal(err)
	}
	r, err := f.load()
	if err != nil || r == nil || movePilot(f, r, pilotConnectPossible) != nil {
		t.Fatal(r, err)
	}
	n := len(fake.ops)
	if retirePilotLookup(ctx, fake, f, record.boot, record.baseline, true) == nil || len(fake.ops) != n {
		t.Fatal("post-admission retirement without session check")
	}
}
