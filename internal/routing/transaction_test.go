package routing

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

type fakeBackend struct {
	calls []string
	fail map[string]bool
	cancel context.CancelFunc
}

func (b *fakeBackend) step(ctx context.Context, s string) error {
	b.calls = append(b.calls, s)
	if s == "ipv4" && b.cancel != nil { b.cancel() }
	if ctx.Err() != nil { return ctx.Err() }
	if b.fail[s] { return errors.New("injected "+s) }
	return nil
}
func (b *fakeBackend) Prepare(c context.Context, t Transition) error { return b.step(c, "prepare") }
func (b *fakeBackend) Recheck(c context.Context, t Transition) error { return b.step(c, "recheck") }
func (b *fakeBackend) Guard(c context.Context, t Transition) error { return b.step(c, "guard") }
func (b *fakeBackend) ApplyIPv4(c context.Context, t Transition) error { return b.step(c, "ipv4") }
func (b *fakeBackend) ApplyIPv6(c context.Context, t Transition) error { return b.step(c, "ipv6") }
func (b *fakeBackend) Verify(c context.Context, t Transition) error { return b.step(c, "verify") }
func (b *fakeBackend) Persist(c context.Context, t Transition) error { return b.step(c, "persist") }
func (b *fakeBackend) Restore(c context.Context, t Transition) error { return b.step(c, "restore") }
func (b *fakeBackend) Unguard(c context.Context, t Transition) error { return b.step(c, "unguard") }
func (b *fakeBackend) Cleanup(c context.Context, t Transition) error { return b.step(c, "cleanup") }

func transition() Transition {
	return Transition{IntentFingerprint:"test-only",
		Previous: []Assignment{{IP:"192.0.2.10", MAC:"02:00:00:00:00:10", Destination:"wgc1"}},
		Desired: []Assignment{{IP:"192.0.2.10", MAC:"02:00:00:00:00:10", Destination:"wan"}},
	}
}
func TestTransactionStagesBeforeGuardAndReleasesAfterVerification(t *testing.T) {
	b := &fakeBackend{}
	out, err := Execute(context.Background(), b, transition())
	want := []string{"prepare","recheck","guard","ipv4","ipv6","verify","persist","unguard","cleanup"}
	if err != nil || !out.Committed || !reflect.DeepEqual(b.calls, want) { t.Fatalf("out=%+v err=%v calls=%v",out,err,b.calls) }
}
func TestTransactionFailureBeforeGuardNeverTouchesLiveRules(t *testing.T) {
	b := &fakeBackend{fail:map[string]bool{"recheck":true}}
	out, err := Execute(context.Background(), b, transition())
	if err == nil || out.GuardMayRemain || !reflect.DeepEqual(b.calls, []string{"prepare","recheck","cleanup"}) { t.Fatalf("out=%+v calls=%v",out,b.calls) }
}
func TestTransactionRollbackAfterEachCriticalFailure(t *testing.T) {
	for _, phase := range []string{"guard","ipv4","ipv6","verify","persist"} {
		t.Run(phase,func(t *testing.T){
			b := &fakeBackend{fail:map[string]bool{phase:true}}
			out, err := Execute(context.Background(), b, transition())
			tail := b.calls[len(b.calls)-3:]
			if err == nil || !out.RolledBack || out.Committed || out.RecoveryRequired || !reflect.DeepEqual(tail,[]string{"restore","unguard","cleanup"}) {
				t.Fatalf("out=%+v calls=%v",out,b.calls)
			}
		})
	}
}
func TestTransactionFailedRestoreKeepsGuardAndRequiresRecovery(t *testing.T) {
	b := &fakeBackend{fail:map[string]bool{"ipv6":true,"restore":true}}
	out, err := Execute(context.Background(), b, transition())
	if err == nil || !out.RecoveryRequired || !out.GuardMayRemain || b.calls[len(b.calls)-1]!="restore" { t.Fatalf("out=%+v calls=%v",out,b.calls) }
}
func TestTransactionCancellationStillRestores(t *testing.T) {
	ctx,cancel := context.WithCancel(context.Background())
	defer cancel()
	b := &fakeBackend{cancel:cancel}
	out, err := Execute(ctx,b,transition())
	if err==nil || !out.RolledBack || out.GuardMayRemain { t.Fatalf("out=%+v calls=%v",out,b.calls) }
}
func TestTransactionNoChangeNeverGuards(t *testing.T) {
	b := &fakeBackend{}
	tr := transition()
	tr.Desired = tr.Previous
	out,err:=Execute(context.Background(),b,tr)
	if err!=nil || out.Phase!="no_change" || len(b.calls)!=0 { t.Fatalf("out=%+v calls=%v",out,b.calls) }
}
func TestTransactionFailedUnguardAfterPersistRequiresRecovery(t *testing.T) {
	b := &fakeBackend{fail:map[string]bool{"unguard":true}}
	out,err:=Execute(context.Background(),b,transition())
	if err==nil || !out.RecoveryRequired || !out.GuardMayRemain || out.RolledBack || b.calls[len(b.calls)-1]!="unguard" { t.Fatalf("out=%+v calls=%v",out,b.calls) }
}
