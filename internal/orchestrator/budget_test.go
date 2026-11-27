package orchestrator
import("context";"errors";"testing";"time";"github.com/Allukardh/Merlin-Nexus/internal/cycle";"github.com/Allukardh/Merlin-Nexus/internal/schedule")
func TestWorkerCooperativeBudgetAndCanceledCompletion(t *testing.T){
 w,now:=fixture(t);w.PassTimeout=2*time.Second
 before,e:=w.Mailbox.Enqueue(boot,schedule.Director,98);if e!=nil{t.Fatal(e)}
 ctx,cancel:=context.WithCancel(context.Background());defer cancel()
 w.Dispatch=func(ctx context.Context,v Work)(Outcome,error){
  d,ok:=ctx.Deadline();if !ok||time.Until(d)>2*time.Second{t.Fatal("deadline absent")}
  cancel()
  return Outcome{Complete:true,Reconciled:true,Probed:true},nil
 }
 out,e:=w.RunOnce(ctx);if !errors.Is(e,context.Canceled)||!out.WorkCompleted||out.CadenceRecorded||out.Status!="completion_unrecorded"{t.Fatal(out,e)}
 m,e:=w.Mailbox.Load(boot,*now);if e!=nil||m!=before{t.Fatal("canceled work consumed events",m,e)}
 w,now=fixture(t);before,e=w.Mailbox.Enqueue(boot,schedule.Director,98);if e!=nil{t.Fatal(e)}
 ctx,cancel=context.WithCancel(context.Background());defer cancel()
 n:=0;w.Inspect=func(context.Context)(cycle.LifecycleInspection,error){n++;if n==2{cancel()};return observed("plan_cycle",true),nil}
 w.Dispatch=func(context.Context,Work)(Outcome,error){return Outcome{Complete:true,Reconciled:true,Probed:true},nil}
 out,e=w.RunOnce(ctx);if !errors.Is(e,context.Canceled)||out.CadenceRecorded||!out.WorkCompleted{t.Fatal(out,e)}
 m,e=w.Mailbox.Load(boot,*now);if e!=nil||m!=before{t.Fatal("canceled post-inspection consumed events",m,e)}
}
func TestWorkerInvalidBudgetAndExpiredParent(t *testing.T){
 w,_:=fixture(t);w.PassTimeout=time.Millisecond
 if _,e:=w.RunOnce(context.Background());e==nil{t.Fatal("invalid budget accepted")}
 w.PassTimeout=0
 ctx,cancel:=context.WithDeadline(context.Background(),time.Now().Add(-time.Second));defer cancel()
 out,e:=w.RunOnce(ctx);if !errors.Is(e,context.DeadlineExceeded)||!out.DeadlineExceeded||out.WorkCompleted{t.Fatal(out,e)}
}
