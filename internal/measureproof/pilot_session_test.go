package measureproof

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"
)

type pilotSessionFixture struct {
	*pilotFake
	fault       string
	copy        pilotSessionBaseline
	retireSeen  bool
	egressReads int
}

func (p *pilotSessionFixture) verifyPilotEnvironment(_ context.Context, b pilotSessionBaseline, shape pilotShape) error {
	if p.copy != b || shape != p.shape || p.fault == "baseline" || p.fault == "environment" && shape == pilotActive {
		return errPilotAudit
	}
	return nil
}

func (p *pilotSessionFixture) socket() socketIdentity {
	cell := containmentCells(containmentPilot)[0]
	return socketIdentity{
		device: cell.iface, index: p.copy.index, mark: cell.mark,
		source: netip.AddrPortFrom(p.copy.source, 45101), ipv6Only: true,
	}
}

func (p *pilotSessionFixture) verifyPilotEgress(_ context.Context, scope pilotEgressScope) (pilotEgressEvidence, error) {
	p.egressReads++
	cell := containmentCells(containmentPilot)[0]
	want := pilotEgressScope{p.copy.record.boot, p.copy.record.baseline, p.copy.index, p.socket().source, cell.target}
	if scope != want || p.fault == "egress_unverified" {
		return pilotEgressEvidence{}, errPilotAdmission
	}
	result := pilotEgressEvidence{scope, [32]byte{1}, p.copy.at}
	switch {
	case p.fault == "egress_wrong_tuple":
		result.scope.local = netip.AddrPortFrom(p.copy.source, 45102)
	case p.fault == "egress_stale":
		result.at = result.at.Add(-time.Second)
	case p.fault == "egress_empty_identity":
		result.identity = [32]byte{}
	case p.fault == "egress_drift_before_connect" && p.egressReads == 2,
		p.fault == "egress_drift_after_connect" && p.egressReads == 3:
		result.identity = [32]byte{2}
	}
	return result, nil
}

func (p *pilotSessionFixture) provePilotRetirement(ctx context.Context, b pilotSessionBaseline, evidence pilotEgressEvidence) error {
	p.retireSeen = true
	if ctx.Err() != nil || p.copy != b || evidence.scope.local != p.socket().source ||
		evidence.identity != ([32]byte{1}) || p.fault == "retirement" {
		return errPilotRetire
	}
	return nil
}

func (p *pilotSessionFixture) lookupPilot(_ context.Context, mark uint32, bound bool) (string, int, error) {
	cell := containmentCells(containmentPilot)[0]
	target := cell.target.Addr().String()
	switch {
	case mark == 0 && !bound:
		if p.shape == pilotActive && p.fault == "wan_drift" {
			return target + " dev ppp0 src 2001:db8::88", 0, nil
		}
		return target + " dev ppp0 src " + p.copy.wan.String(), 0, nil
	case p.shape == pilotGuardPair && !bound && (mark == cell.mark || mark == cell.mark|1):
		if p.fault == "guard_error" {
			return "RTNETLINK answers: Permission denied", 2, errors.New("exec failure")
		}
		if p.fault == "guard_enoent" || p.fault == "retained_proof" && slices.Contains(p.ops, pilotDeleteLookup) {
			return "RTNETLINK answers: Network is unreachable", 2, nil
		}
		return "RTNETLINK answers: Permission denied", 2, nil
	case p.shape == pilotActive && mark == cell.mark|1 && !bound:
		if p.fault == "variant_leak" {
			return target + " dev ppp0 src " + p.copy.wan.String(), 0, nil
		}
		return "RTNETLINK answers: Permission denied", 2, nil
	case p.shape == pilotActive && mark == cell.mark:
		source := p.copy.source.String()
		if p.fault == "bound_source" && bound {
			source = "2001:db8::99"
		}
		if p.fault == "other_device" && !bound {
			return target + " dev ppp0 src " + p.copy.wan.String(), 0, nil
		}
		return target + " dev wgc1 src " + source, 0, nil
	default:
		return "", 1, errPilotAdmission
	}
}

func TestGuardedPilotSession(t *testing.T) {
	for _, tc := range []struct {
		fault             string
		phase             pilotPhase
		admitted, retired bool
		err               error
	}{
		{"", pilotRetained, true, true, nil},
		{"baseline", 0, false, false, errPilotAdmission},
		{"stale", 0, false, false, errPilotAdmission},
		{"guard_error", pilotPairOwned, false, false, errPilotAdmission},
		{"guard_enoent", pilotPairOwned, false, false, errPilotAdmission},
		{"unowned_lookup", pilotLookupAdding, false, false, errPilotAdmission},
		{"environment", pilotRetained, false, true, errPilotAdmission},
		{"wrong_socket_mark", pilotRetained, false, true, errPilotAdmission},
		{"peer_already_set", pilotRetained, false, true, errPilotAdmission},
		{"egress_unverified", pilotRetained, false, true, errPilotAdmission},
		{"egress_wrong_tuple", pilotRetained, false, true, errPilotAdmission},
		{"egress_stale", pilotRetained, false, true, errPilotAdmission},
		{"egress_empty_identity", pilotRetained, false, true, errPilotAdmission},
		{"egress_drift_before_connect", pilotConnectPossible, false, false, errPilotRetire},
		{"egress_drift_after_connect", pilotConnectPossible, true, false, errPilotRetire},
		{"wan_drift", pilotRetained, false, true, errPilotAdmission},
		{"bound_source", pilotRetained, false, true, errPilotAdmission},
		{"other_device", pilotRetained, false, true, errPilotAdmission},
		{"variant_leak", pilotRetained, false, true, errPilotAdmission},
		{"observer_setup", pilotRetained, false, true, errPilotTrial},
		{"cancel_before_connect", pilotRetained, false, true, errPilotAdmission},
		{"cancel_after_connect", pilotRetained, true, true, errPilotTrial},
		{"double_admit", pilotRetained, true, true, errPilotAdmission},
		{"no_positive_result", pilotRetained, true, true, errPilotTrial},
		{"retirement", pilotConnectPossible, true, false, errPilotRetire},
		{"foreign_after_trial", pilotConnectPossible, true, false, errPilotRetire},
		{"delete_uncertain", pilotConnectDeleting, true, false, errPilotRetire},
		{"retained_proof", pilotConnectDeleting, true, false, errPilotRetire},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			ledger, fake, record := pilotLedgerFixture(t)
			now := time.Unix(100, 0)
			base := pilotSessionBaseline{record, netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), 7, now}
			if tc.fault == "stale" {
				base.at = now.Add(-MaxEnvironmentAge - time.Second)
			}
			port := &pilotSessionFixture{pilotFake: fake, fault: tc.fault, copy: base}
			if tc.fault == "unowned_lookup" {
				fake.fail = pilotAddLookup
			}
			if tc.fault == "delete_uncertain" {
				fake.fail = pilotDeleteLookup
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var connects int
			got, err := runGuardedPilot(ctx, port, ledger, base, func() time.Time { return now }, func(_ context.Context, admit func(socketIdentity) error) error {
				if tc.fault == "observer_setup" {
					return errPilotTrial
				}
				if tc.fault == "cancel_before_connect" {
					cancel()
				}
				socket := port.socket()
				switch tc.fault {
				case "wrong_socket_mark":
					socket.mark = 0
				case "peer_already_set":
					socket.peer = containmentCells(containmentPilot)[0].target
				}
				if err := admit(socket); err != nil {
					return err
				}
				saved, e := ledger.load()
				if e != nil || saved == nil || saved.phase != pilotConnectPossible {
					t.Fatal("admission returned before durable receipt", saved, e)
				}
				connects++
				switch tc.fault {
				case "double_admit":
					if admit(socket) == nil {
						t.Fatal("second admission accepted")
					}
				case "foreign_after_trial":
					fake.foreign = true
				case "cancel_after_connect":
					cancel()
				case "no_positive_result":
					return errPilotTrial
				}
				return nil
			})
			if !errors.Is(err, tc.err) || got != (pilotSessionResult{tc.admitted, tc.retired}) {
				t.Fatal(got, err, fake.ops)
			}
			if connects > 1 || (connects == 1) != tc.admitted {
				t.Fatal("connect count", connects)
			}
			saved, e := ledger.load()
			if e != nil || tc.phase == 0 && saved != nil || tc.phase != 0 && (saved == nil || saved.phase != tc.phase) {
				t.Fatal(saved, e)
			}
			if tc.retired && (fake.shape != pilotGuardPair || !slices.Equal(fake.ops, []pilotOp{pilotAddBase, pilotAddVariant, pilotAddLookup, pilotDeleteLookup})) {
				t.Fatal(fake.shape, fake.ops)
			}
			if !tc.retired && tc.fault != "delete_uncertain" && tc.fault != "retained_proof" && slices.Contains(fake.ops, pilotDeleteLookup) {
				t.Fatal("deleted without evidence", fake.ops)
			}
			if tc.phase == pilotConnectPossible || tc.phase == pilotConnectDeleting {
				n := len(fake.ops)
				if retainPilot(context.Background(), &pilotSessionRules{port, base, containmentCells(containmentPilot)[0]}, ledger, record.boot, record.baseline) == nil || n != len(fake.ops) {
					t.Fatal("pre-connect retirement adopted post-admission state")
				}
			}
			wantRetireProof := tc.admitted && tc.fault != "foreign_after_trial" && tc.fault != "egress_drift_after_connect"
			if port.retireSeen != wantRetireProof {
				t.Fatal("retirement proof calls", port.retireSeen)
			}
		})
	}
}

type uncertainAdmissionLedger struct {
	pilotLedger
	persist bool
}

func (j uncertainAdmissionLedger) replace(old, next *pilotRecord) error {
	if next.phase != pilotConnectPossible {
		return j.pilotLedger.replace(old, next)
	}
	if j.persist {
		if err := j.pilotLedger.replace(old, next); err != nil {
			return err
		}
	}
	return errRuleOwnership
}

func TestGuardedPilotUncertainAdmissionWrite(t *testing.T) {
	for _, persist := range []bool{false, true} {
		f, fake, record := pilotLedgerFixture(t)
		now := time.Unix(100, 0)
		base := pilotSessionBaseline{record, netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), 7, now}
		port := &pilotSessionFixture{pilotFake: fake, copy: base}
		j := uncertainAdmissionLedger{f, persist}
		out, err := runGuardedPilot(context.Background(), port, j, base, func() time.Time { return now }, func(_ context.Context, admit func(socketIdentity) error) error {
			err := admit(port.socket())
			if err == nil {
				t.Fatal("admitted after uncertain write")
			}
			return err
		})
		want := pilotLookupOwned
		if persist {
			want = pilotConnectPossible
		}
		got, readErr := f.load()
		if !errors.Is(err, errPilotAdmission) || !errors.Is(err, errPilotRetire) || out != (pilotSessionResult{}) ||
			readErr != nil || got == nil || got.phase != want || fake.shape != pilotActive || slices.Contains(fake.ops, pilotDeleteLookup) {
			t.Fatal(out, err, got, fake.ops, readErr)
		}
	}
}

func TestGuardedPilotPostAdmissionDeleteCannotReplay(t *testing.T) {
	f, fake, record := pilotLedgerFixture(t)
	now := time.Unix(100, 0)
	base := pilotSessionBaseline{record, netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), 7, now}
	port := &pilotSessionFixture{pilotFake: fake, copy: base}
	rules := pilotSessionRules{port, base, containmentCells(containmentPilot)[0]}
	ctx := context.Background()
	if err := stagePilot(ctx, rules, f, record); err != nil {
		t.Fatal(err)
	}
	r, err := f.load()
	if err != nil || r == nil || movePilot(f, r, pilotConnectPossible) != nil || movePilot(f, r, pilotConnectDeleting) != nil {
		t.Fatal(r, err)
	}
	// Both possible physical outcomes after a process interruption.
	for _, shape := range []pilotShape{pilotActive, pilotGuardPair} {
		fake.shape = shape
		ops := len(fake.ops)
		if err := retirePilotLookup(ctx, rules, f, record.boot, record.baseline, true); err == nil || len(fake.ops) != ops {
			t.Fatal("post-admission delete replayed", err, fake.ops)
		}
	}
}
