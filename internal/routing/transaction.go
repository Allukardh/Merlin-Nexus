package routing

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// Transaction is an orchestration contract for a future real kernel backend.
// It is not connected to the preview CLI. Backend implementations must
// maintain a durable-in-/tmp recovery journal and hold one shared control lock
// for the final recheck through guard release. No network waits inside Guard.
type Transition struct {
	IntentFingerprint string
	PreviousIntentFingerprint string // nonempty only for explicit changed-intent transactions
	Previous          []Assignment
	Desired           []Assignment
}

type Assignment struct {
	IP, MAC, Destination string
}

// Backend methods are idempotent against an exact ownership ledger.
// Prepare may stage detached objects but must not change live forwarding.
// Recheck verifies the original intent, active routes, and freshness.
// Guard blocks only affected external egress while rules are changing;
// if Guard partially fails, Restore must handle both families safely.
// Verify checks kernel routing, guards and ownership, not just exit codes.
// Persist writes the verified assignment/ledger and marks journal progress.
// Restore restores AND verifies previous routing and state before Unguard.
// Unguard must never remove other projects' rules or a foreign guard.
type Backend interface {
	Prepare(context.Context, Transition) error
	Recheck(context.Context, Transition) error
	Guard(context.Context, Transition) error
	ApplyIPv4(context.Context, Transition) error
	ApplyIPv6(context.Context, Transition) error
	Verify(context.Context, Transition) error
	Persist(context.Context, Transition) error
	Restore(context.Context, Transition) error
	Unguard(context.Context, Transition) error
	Cleanup(context.Context, Transition) error
}

type TransactionResult struct {
	StatePersisted   bool          `json:"state_persisted"`
	Committed        bool          `json:"committed"`
	RolledBack       bool          `json:"rolled_back"`
	RecoveryRequired bool          `json:"recovery_required"`
	GuardMayRemain   bool          `json:"guard_may_remain"`
	Phase            string        `json:"phase"`
	Preparation      time.Duration `json:"preparation_ns"`
	GuardWindow      time.Duration `json:"guard_window_ns"`
}

func validateAssignments(items []Assignment) error {
	ips, macs := map[string]bool{}, map[string]bool{}
	for _, a := range items {
		// The real backend must additionally verify exact IP/MAC mapping,
		// native policy and candidate route evidence against discovery.
		ip, ipErr := netip.ParseAddr(a.IP)
		mac, macErr := net.ParseMAC(a.MAC)
		if ipErr != nil || !ip.Is4() || ip.String() != a.IP || macErr != nil || len(mac) != 6 || !validPath(a.Destination) || ips[a.IP] || macs[mac.String()] {
			return fmt.Errorf("invalid or duplicate assignment %q", a.IP)
		}
		ips[a.IP], macs[mac.String()] = true, true
	}
	return nil
}

func equalAssignments(a, b []Assignment) bool {
	if len(a) != len(b) { return false }
	m := make(map[string]Assignment, len(a))
	for _, v := range a { m[v.IP] = v }
	for _, v := range b {
		if m[v.IP] != v { return false }
	}
	return true
}

// Execute stages before the guarded critical section. A caller must not use
// this until a real backend meets the contract and physical gates are passed.
// Recovery is given a separate bounded context even if the initiating command
// was canceled. A failed rollback leaves recovery explicitly required;
// no speculative guard removal follows a failed verification.
func Execute(ctx context.Context, b Backend, t Transition) (TransactionResult, error) {
	out := TransactionResult{Phase: "validate"}
	if b == nil || t.IntentFingerprint == "" {
		return out, errors.New("backend and intent fingerprint required")
	}
	if err := validateAssignments(t.Previous); err != nil { return out, err }
	if err := validateAssignments(t.Desired); err != nil { return out, err }
	// No desired change must never cause a new outage. Native drift repair
	// is a distinct backend operation, not an excuse to run this transition.
	if t.PreviousIntentFingerprint==t.IntentFingerprint{return out,fmt.Errorf("explicit intent must differ")}
	if equalAssignments(t.Previous, t.Desired) && t.PreviousIntentFingerprint=="" {
		out.Phase = "no_change"
		return out, nil
	}
	clean := func() error {
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		return b.Cleanup(c, t)
	}
	start := time.Now()
	out.Phase = "prepare"
	if err := b.Prepare(ctx, t); err != nil {
		cleanupErr := clean()
		out.RecoveryRequired = cleanupErr != nil
		return out, errors.Join(err, cleanupErr)
	}
	out.Phase = "recheck"
	if err := b.Recheck(ctx, t); err != nil {
		cleanupErr := clean()
		out.RecoveryRequired = cleanupErr != nil
		return out, errors.Join(err, cleanupErr)
	}
	out.Preparation = time.Since(start)
	guardStart := time.Now()
	rollback := func(cause error) (TransactionResult, error) {
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if err := b.Restore(c, t); err != nil {
			out.RecoveryRequired, out.GuardMayRemain = true, true
			out.GuardWindow = time.Since(guardStart)
			return out, errors.Join(cause, fmt.Errorf("restore failed: %w", err))
		}
		out.RolledBack = true
		if err := b.Unguard(c, t); err != nil {
			out.RecoveryRequired, out.GuardMayRemain = true, true
			out.GuardWindow = time.Since(guardStart)
			return out, errors.Join(cause, fmt.Errorf("restored but guard release failed: %w", err))
		}
		out.GuardWindow = time.Since(guardStart)
		cleanupErr := clean()
		out.RecoveryRequired = cleanupErr != nil
		return out, errors.Join(cause, cleanupErr)
	}
	for _, step := range []struct {
		name string
		fn   func(context.Context, Transition) error
	}{
		{"guard", b.Guard},
		{"ipv4", b.ApplyIPv4},
		{"ipv6", b.ApplyIPv6},
		{"verify", b.Verify},
		{"persist", b.Persist},
	} {
		out.Phase = step.name
		if err := step.fn(ctx, t); err != nil { return rollback(err) }
	}
	out.StatePersisted = true
	out.Phase = "unguard"
	if err := b.Unguard(ctx, t); err != nil {
		// Persisted routes are coherent, but the guard may be partially
		// released. Do not switch back without a new verified recovery.
		out.RecoveryRequired, out.GuardMayRemain = true, true
		out.GuardWindow = time.Since(guardStart)
		return out, fmt.Errorf("new state persisted; guard release failed: %w", err)
	}
	out.Committed = true
	out.GuardWindow = time.Since(guardStart)
	out.Phase = "cleanup"
	if err := clean(); err != nil {
		out.RecoveryRequired = true
		return out, fmt.Errorf("committed; staged cleanup failed: %w", err)
	}
	out.Phase = "complete"
	return out, nil
}
