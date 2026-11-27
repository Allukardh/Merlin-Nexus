package control

import(
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

type backend struct{ t *testing.T; store Store; fail string; failRestore bool; calls int; crash bool }
func(b *backend)step(phase string)error{
	b.calls++
	r,err:=b.store.Load()
	if err!=nil || r==nil || r.Phase!=phase{b.t.Fatalf("missing write-ahead %s: %+v %v",phase,r,err)}
	if b.crash && phase=="ipv6"{panic("simulated process interruption")}
	if b.fail==phase || (phase=="restore"&&b.failRestore){return errors.New("injected "+phase)}
	return nil
}
func(b *backend)Prepare(context.Context,routing.Transition)error{return b.step("prepare")}
func(b *backend)Recheck(context.Context,routing.Transition)error{return b.step("recheck")}
func(b *backend)Guard(context.Context,routing.Transition)error{return b.step("guard")}
func(b *backend)ApplyIPv4(context.Context,routing.Transition)error{return b.step("ipv4")}
func(b *backend)ApplyIPv6(context.Context,routing.Transition)error{return b.step("ipv6")}
func(b *backend)Verify(context.Context,routing.Transition)error{return b.step("verify")}
func(b *backend)Persist(context.Context,routing.Transition)error{return b.step("persist")}
func(b *backend)Restore(context.Context,routing.Transition)error{return b.step("restore")}
func(b *backend)Unguard(context.Context,routing.Transition)error{
 if b.fail=="ipv6"{return b.step("rollback_unguard")};return b.step("unguard")
}
func(b *backend)Cleanup(context.Context,routing.Transition)error{return b.step("cleanup")}

func setup(t *testing.T)(Controller,*backend,routing.Transition){
	t.Helper()
	dir:=filepath.Join(t.TempDir(),"private")
	if err:=os.Mkdir(dir,0700);err!=nil{t.Fatal(err)}
	c:=Controller{LockPath:filepath.Join(dir,"lock"),Journal:Store{Path:filepath.Join(dir,"journal")}}
	b:=&backend{t:t,store:c.Journal}
	tr:=routing.Transition{IntentFingerprint:"fixture",
		Previous:[]routing.Assignment{{IP:"192.0.2.10",MAC:"02:00:00:00:00:10",Destination:"wgc1"}},
		Desired:[]routing.Assignment{{IP:"192.0.2.10",MAC:"02:00:00:00:00:10",Destination:"wan"}},
	}
	return c,b,tr
}
func TestCommitAndVerifiedRollbackClearJournal(t *testing.T){
	for _,phase:=range []string{"","ipv6"}{
		c,b,tr:=setup(t);b.fail=phase
		out,err:=c.Execute(context.Background(),b,tr,kernelrules.Ledger{},kernelrules.Ledger{})
		if phase=="" && (err!=nil || !out.Committed){t.Fatalf("%+v %v",out,err)}
		if phase!="" && (err==nil || !out.RolledBack){t.Fatalf("%+v %v",out,err)}
		if r,err:=c.Journal.Load();err!=nil || r!=nil{t.Fatalf("journal %+v %v",r,err)}
	}
}
func TestFailedRestoreBlocksFutureWriters(t *testing.T){
	c,b,tr:=setup(t);b.fail="ipv6";b.failRestore=true
	out,err:=c.Execute(context.Background(),b,tr,kernelrules.Ledger{},kernelrules.Ledger{})
	if !errors.Is(err,ErrRecoveryRequired)||!out.GuardMayRemain{t.Fatalf("%+v %v",out,err)}
	r,err:=c.Journal.Load();if err!=nil||r==nil||r.Phase!="recovery_required"{t.Fatalf("%+v %v",r,err)}
	n:=b.calls
	if _,err=c.Execute(context.Background(),b,tr,kernelrules.Ledger{},kernelrules.Ledger{});!errors.Is(err,ErrRecoveryRequired)||b.calls!=n{t.Fatal("pending transaction did not block")}
}
func TestLockContentionAndCrashJournal(t *testing.T){
	c,b,tr:=setup(t)
	l,err:=runlock.Acquire(c.LockPath);if err!=nil{t.Fatal(err)}
	if _,err=c.Execute(context.Background(),b,tr,kernelrules.Ledger{},kernelrules.Ledger{});!errors.Is(err,runlock.ErrBusy)||b.calls!=0{t.Fatal("concurrent writer admitted")}
	if err=l.Release();err!=nil{t.Fatal(err)}
	b.crash=true
	func(){defer func(){if recover()==nil{t.Fatal("expected interruption")}}();_,_=c.Execute(context.Background(),b,tr,kernelrules.Ledger{},kernelrules.Ledger{})}()
	r,err:=c.Journal.Load();if err!=nil||r==nil||r.Phase!="ipv6"{t.Fatalf("lost interrupted phase %+v %v",r,err)}
	if _,err=c.Execute(context.Background(),b,tr,kernelrules.Ledger{},kernelrules.Ledger{});!errors.Is(err,ErrRecoveryRequired){t.Fatal("interrupted writer not blocked")}
}
func TestCorruptJournalRefused(t *testing.T){
	c,b,tr:=setup(t)
	if err:=os.WriteFile(c.Journal.Path,[]byte("{bad"),0600);err!=nil{t.Fatal(err)}
	if _,err:=c.Execute(context.Background(),b,tr,kernelrules.Ledger{},kernelrules.Ledger{});!errors.Is(err,ErrRecoveryRequired)||b.calls!=0{t.Fatal("corrupt evidence ignored")}
}
