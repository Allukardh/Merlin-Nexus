package control

import (
	"context"
	"errors"
	"fmt"

	"github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
	"github.com/Allukardh/Merlin-Nexus/internal/firewall"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

type Controller struct {
	LockPath string
	Journal Store
}

func DefaultController()Controller{return Controller{LockPath:runlock.DefaultPath,Journal:Store{Path:DefaultJournal}}}

// Execute serializes preparation through cleanup, writes before every step,
// and refuses a new transaction while a previous journal remains. A process
// death releases flock but does not erase the recovery record.
func (c Controller) Execute(ctx context.Context,b routing.Backend,t routing.Transition,before,after kernelrules.Ledger)(out routing.TransactionResult,err error){
	return c.ExecuteDetailed(ctx,b,t,before,after,nil)
}

func (c Controller) ExecuteDetailed(ctx context.Context,b routing.Backend,t routing.Transition,before,after kernelrules.Ledger,fw *FirewallRecord)(out routing.TransactionResult,err error){
	if b==nil{return out,fmt.Errorf("nil backend")}
	lock,err:=runlock.Acquire(c.LockPath);if err!=nil{return out,err}
	defer func(){err=errors.Join(err,lock.Release())}()
	pending,err:=c.Journal.Load()
	if err!=nil{return out,errors.Join(ErrRecoveryRequired,err)}
	if pending!=nil{return out,ErrRecoveryRequired}
	rec:=Record{Schema:Schema,Phase:"begin",Transition:t,Before:before,After:after,Firewall:fw}
	if provider,ok:=b.(interface{RecoveryIdentity(context.Context)(*RecoveryIdentity,error)});ok{
		rec.Identity,err=provider.RecoveryIdentity(ctx);if err!=nil{return out,err}
	}
	if err=c.Journal.Save(rec);err!=nil{return out,err}
	j:=&journalBackend{Backend:b,store:c.Journal,record:rec}
	if recorder,ok:=b.(interface{SetStageRecorder(func(firewall.Chain,string)error)});ok{
		recorder.SetStageRecorder(j.recordStage)
		defer recorder.SetStageRecorder(nil)
	}
	out,err=routing.Execute(ctx,j,t)
	j.record.Result=&out
	// A recovery/cleanup failure leaves evidence for explicit inspection.
	// If journaling itself failed before a kernel call, the old record is
	// still useful; don't discard it merely because rollback returned.
	if out.RecoveryRequired || j.writeFailed {
		j.record.Phase="recovery_required"
		return out,errors.Join(err,ErrRecoveryRequired,c.Journal.Save(j.record))
	}
	j.record.Phase="finished"
	if e:=c.Journal.Save(j.record);e!=nil{return out,errors.Join(err,ErrRecoveryRequired,e)}
	if e:=c.Journal.clear();e!=nil{return out,errors.Join(err,ErrRecoveryRequired,e)}
	return out,err
}

type journalBackend struct{
	routing.Backend
	store Store
	record Record
	writeFailed bool
 restored bool
}
func(j *journalBackend)step(ctx context.Context,t routing.Transition,phase string,fn func(context.Context,routing.Transition)error)error{
	j.record.Phase=phase
	if err:=j.store.Save(j.record);err!=nil{
		j.writeFailed=true
		return fmt.Errorf("journal before %s: %w",phase,err)
	}
	return fn(ctx,t)
}
func(j *journalBackend)Prepare(c context.Context,t routing.Transition)error{return j.step(c,t,"prepare",j.Backend.Prepare)}
func(j *journalBackend)Recheck(c context.Context,t routing.Transition)error{return j.step(c,t,"recheck",j.Backend.Recheck)}
func(j *journalBackend)Guard(c context.Context,t routing.Transition)error{return j.step(c,t,"guard",j.Backend.Guard)}
func(j *journalBackend)ApplyIPv4(c context.Context,t routing.Transition)error{return j.step(c,t,"ipv4",j.Backend.ApplyIPv4)}
func(j *journalBackend)ApplyIPv6(c context.Context,t routing.Transition)error{return j.step(c,t,"ipv6",j.Backend.ApplyIPv6)}
func(j *journalBackend)Verify(c context.Context,t routing.Transition)error{return j.step(c,t,"verify",j.Backend.Verify)}
func(j *journalBackend)Persist(c context.Context,t routing.Transition)error{return j.step(c,t,"persist",j.Backend.Persist)}
func(j *journalBackend)Restore(c context.Context,t routing.Transition)error{
 err:=j.step(c,t,"restore",j.Backend.Restore);j.restored=err==nil;return err
}
func(j *journalBackend)Unguard(c context.Context,t routing.Transition)error{
 phase:="unguard";if j.restored{phase="rollback_unguard"}
 return j.step(c,t,phase,j.Backend.Unguard)
}
func(j *journalBackend)Cleanup(c context.Context,t routing.Transition)error{return j.step(c,t,"cleanup",j.Backend.Cleanup)}

func(j *journalBackend)recordStage(c firewall.Chain,status string)error{
 if j.record.Phase!="prepare"{return fmt.Errorf("chain stage outside prepare")}
 if err:=j.record.updateStage(c,status);err!=nil{j.writeFailed=true;return err}
 if err:=j.store.Save(j.record);err!=nil{j.writeFailed=true;return fmt.Errorf("stage journal: %w",err)}
 return nil
}
