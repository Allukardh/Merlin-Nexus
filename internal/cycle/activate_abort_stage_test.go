package cycle

import(
 "context"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
)

func TestPendingInitialAbortStageReceipts(t *testing.T){
 ctx:=context.Background()
 f,_,g,p,prior,original:=initialAbortFixture(t,true,"activate_verify")
 x,e:=control.RecordFingerprint(original);if e!=nil{t.Fatal(e)}
 inspection,e:=g.InspectInitialAbort(ctx,f.ctl,p,x);if e!=nil||inspection.Record==nil{t.Fatal(inspection,e)}
 r:=*inspection.Record
 d:=firewall.Driver{Runner:f.k}
 check:=func(ok bool){
  t.Helper()
  n:=f.k.writes
  v,e:=control.InspectPendingInitialAbortStage(ctx,f.k,r)
  if (e==nil)!=ok||f.k.writes!=n{t.Fatal(r.Phase,v,e)}
 }
 check(true)
 v:=r.Firewall.After.Final[0]
 if e=d.Detach(ctx,v);e!=nil{t.Fatal(e)}
 check(false) // No durable attempt.
 r.InitialAbort.Detached=append(r.InitialAbort.Detached,control.StageEvidence{Name:v.Name,Status:"started"})
 check(true) // Interrupted after actual detachment.
 r.InitialAbort.Detached[0].Status="detached"
 check(true)
 if e=d.AttachFirst(ctx,v);e!=nil{t.Fatal(e)}
 check(false) // Completed attachment reappeared.
 if e=d.Detach(ctx,v);e!=nil{t.Fatal(e)}
 for _,v:=range r.Firewall.After.Final[1:]{
  r.InitialAbort.Detached=append(r.InitialAbort.Detached,control.StageEvidence{Name:v.Name,Status:"started"})
  check(true)
  if e=d.Detach(ctx,v);e!=nil{t.Fatal(e)}
  check(true)
  r.InitialAbort.Detached[len(r.InitialAbort.Detached)-1].Status="detached"
 }
 r.Phase="activate_abort_rules";check(true)
 for n:=range f.k.rules["-6"]{delete(f.k.rules["-6"],n);check(true)}
 f.k.rules["-6"][12105]=[]string{"from","all","fwmark","0x50000/0xf0000","lookup","wgc5"}
 check(false);delete(f.k.rules["-6"],12105)
 guards:=r.Firewall.After.Temporary
 if e=d.Detach(ctx,guards[1]);e!=nil{t.Fatal(e)}
 check(false)
 if e=d.AttachFirst(ctx,guards[1]);e!=nil{t.Fatal(e)}
 r.Phase="activate_abort_verify";check(true)
 r.Phase="activate_abort_release";check(true)
 if e=d.Detach(ctx,guards[0]);e!=nil{t.Fatal(e)}
 check(false)
 r.InitialAbort.Released=append(r.InitialAbort.Released,control.StageEvidence{Name:guards[0].Name,Status:"started"})
 check(true)
 r.InitialAbort.Released[0].Status="released";check(true)
 if e=d.AttachFirst(ctx,guards[0]);e!=nil{t.Fatal(e)}
 check(false)
 if e=d.Detach(ctx,guards[0]);e!=nil{t.Fatal(e)}
 r.InitialAbort.Released=append(r.InitialAbort.Released,control.StageEvidence{Name:guards[1].Name,Status:"started"})
 check(true)
 if e=d.Detach(ctx,guards[1]);e!=nil{t.Fatal(e)}
 check(true);r.InitialAbort.Released[1].Status="released"
 r.Phase="activate_abort_cleanup";check(true)
 all:=append(append([]firewall.Chain{},r.Firewall.After.Final...),guards...)
 // Partial prefix is only accepted for the recorded started cleanup.
 tab:=f.k.tables["iptables/filter"];rows:=tab.chains[all[0].Name]
 tab.chains[all[0].Name]=rows[:len(rows)-1];check(false)
 r.InitialAbort.Removed=append(r.InitialAbort.Removed,control.StageEvidence{Name:all[0].Name,Status:"started"})
 check(true)
 if e=d.RemoveDetached(ctx,all[0]);e!=nil{t.Fatal(e)}
 check(true);r.InitialAbort.Removed[0].Status="removed"
 tab.chains[all[0].Name]=nil;check(false);delete(tab.chains,all[0].Name)
 for _,v:=range all[1:]{
  r.InitialAbort.Removed=append(r.InitialAbort.Removed,control.StageEvidence{Name:v.Name,Status:"started"})
  check(true)
  if e=d.RemoveDetached(ctx,v);e!=nil{t.Fatal(e)}
  check(true);r.InitialAbort.Removed[len(r.InitialAbort.Removed)-1].Status="removed"
 }
 check(true)
 out,e:=control.InspectPendingInitialAbortStage(ctx,f.k,r);if e!=nil||len(out.Plan.Observed)!=0{t.Fatal(out,e)}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,prior){t.Fatal(st,e)}
 if j,e:=f.ctl.Journal.Load();e!=nil||j==nil||!reflect.DeepEqual(*j,original){t.Fatal(j,e)}
}
func TestInitialAbortReceiptValidation(t *testing.T){
 ctx:=context.Background();f,_,g,p,_,original:=initialAbortFixture(t,false,"activate_attach")
 x,e:=control.RecordFingerprint(original);if e!=nil{t.Fatal(e)}
 q,e:=g.InspectInitialAbort(ctx,f.ctl,p,x);if e!=nil||q.Record==nil{t.Fatal(q,e)}
 for _,change:=range []func(*control.Record){
  func(r *control.Record){r.InitialAbort.InitialAttached=[]string{"NX6FA"}},
  func(r *control.Record){r.Phase="activate_abort_rules"},
  func(r *control.Record){r.InitialAbort.Detached=[]control.StageEvidence{{Name:"NX6FA",Status:"detached"}}},
  func(r *control.Record){r.InitialAbort.Released=[]control.StageEvidence{{Name:"NX4TX",Status:"started"}}},
  func(r *control.Record){r.InitialAbort.Removed=[]control.StageEvidence{{Name:"NX4FA",Status:"removed"}}},
 }{
  r:=copyRetirementJournal(t,*q.Record);change(&r)
  if r.Validate()==nil{t.Fatal("invalid abort receipts accepted")}
 }
}
