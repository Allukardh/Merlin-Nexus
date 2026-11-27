package cycle

import(
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "os"
 "reflect"
 "strings"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/doctor"
 "github.com/Allukardh/Merlin-Nexus/internal/drift"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
)

func copyRetirementJournal(t *testing.T,r control.Record)control.Record{
 t.Helper()
 raw,e:=json.Marshal(r);if e!=nil{t.Fatal(e)}
 var out control.Record
 if e=json.Unmarshal(raw,&out);e!=nil{t.Fatal(e)}
 return out
}

func guardedRetirementJournal(t *testing.T,r control.Record)control.Record{
 t.Helper()
 r=copyRetirementJournal(t,r)
 r.Phase="retire_rules"
 for _,c:=range r.Firewall.After.Temporary{
  r.Stages=append(r.Stages,control.StageEvidence{Name:c.Name,Status:"created_complete"})
  r.Retirement.Guards=append(r.Retirement.Guards,control.StageEvidence{Name:c.Name,Status:"attached"})
 }
 if e:=r.Validate();e!=nil{t.Fatal(e)}
 return r
}

func TestExpandedRetirementRecordRoundTrip(t *testing.T){
 for _,shared:=range []bool{false,true}{
  for _,overlays:=range []int{0,1,2}{
   f,p,a,s:=expandedRetirementFixture(t,overlays,shared)
   q,e:=PrepareExpandedIdleRelease(p,integrationBoot,a,s,a.LAN,1600);if e!=nil{t.Fatal(e)}
   r,e:=ExpandedRetirementRecord(q.Before,q.After);if e!=nil{t.Fatal(e)}
   if r.RetirementMode!=q.Scope.Mode||!reflect.DeepEqual(r.Firewall.After.Temporary,q.Temporary)||!reflect.DeepEqual(r.Firewall.After.AffectedMACs,q.AffectedMACs){t.Fatal(r)}
   r=guardedRetirementJournal(t,r)
   if e=f.ctl.Journal.Save(r);e!=nil{t.Fatal(e)}
   j,e:=f.ctl.Journal.Load();if e!=nil||j==nil{t.Fatal(e)}
   before,after,e:=DecodeExpandedRetirement(*j)
   if e!=nil||!reflect.DeepEqual(before,q.Before)||!reflect.DeepEqual(after,q.After){t.Fatal("typed round trip",e)}
   if _,_,e=DecodeRetirement(*j);e==nil{t.Fatal("legacy decoder accepted expanded journal")}
   if _,e=control.RecordFingerprint(*j);e!=nil{t.Fatal(e)}
   // An expanded record can be represented but must not be scheduled.
   v:=ClassifyLifecycle(p,integrationBoot,&a,j,s,drift.Report{Classification:"intact"},a.LAN,1600)
   if v.Action!="blocked"||!strings.Contains(v.Reason,"expanded retirement"){t.Fatal(v)}
   j.Phase="retire_rollback"
   e=j.Validate()
   if (e==nil)!=(overlays==2){t.Fatal("rollback phase classification",e)}
  }
 }
}

func TestLegacyRetirementJournalCompatibility(t *testing.T){
 f,_,_,p,a:=retireFixture(t)
 s:=discovery.Read(context.Background(),f.k,f.gate.Files,1600)
 q,e:=PrepareIdleRelease(p,integrationBoot,a,s,a.LAN,1600);if e!=nil{t.Fatal(e)}
 legacy,e:=retirementRecord(q.Before,q.After);if e!=nil{t.Fatal(e)}
 raw,e:=json.Marshal(legacy);if e!=nil||bytes.Contains(raw,[]byte("retirement_mode")){t.Fatal("legacy wire format changed",e)}
 legacy=copyRetirementJournal(t,legacy)
 before,after,e:=DecodeRetirement(legacy)
 if e!=nil||!reflect.DeepEqual(before,q.Before)||!reflect.DeepEqual(after,q.After){t.Fatal(e)}
 if _,_,e=DecodeExpandedRetirement(legacy);e==nil{t.Fatal("expanded decoder inferred missing mode")}
 explicit,e:=ExpandedRetirementRecord(q.Before,q.After);if e!=nil{t.Fatal(e)}
 if explicit.RetirementMode!=control.RetirementRestorable{t.Fatal(explicit.RetirementMode)}
 x,e:=control.RecordFingerprint(legacy);if e!=nil{t.Fatal(e)}
 y,e:=control.RecordFingerprint(explicit);if e!=nil||x==y{t.Fatal("mode not included in fingerprint",e)}
 // The payload and all policy evidence remain identical.
 explicit.RetirementMode=""
 if !reflect.DeepEqual(explicit,legacy){t.Fatal("legacy evidence changed")}
}

func TestExpandedRetirementTamperRefusal(t *testing.T){
 _,p,a,s:=expandedRetirementFixture(t,1,true)
 q,e:=PrepareExpandedIdleRelease(p,integrationBoot,a,s,a.LAN,1600);if e!=nil{t.Fatal(e)}
 r,e:=ExpandedRetirementRecord(q.Before,q.After);if e!=nil{t.Fatal(e)}
 for _,tc:=range []struct{name string;change func(*control.Record)}{
  {"missing mode",func(r *control.Record){r.RetirementMode=""}},
  {"forged restorable",func(r *control.Record){r.RetirementMode=control.RetirementRestorable}},
  {"unknown mode",func(r *control.Record){r.RetirementMode="unknown"}},
  {"missing IPv6 destination",func(r *control.Record){r.Before.IPv6=nil}},
  {"foreign IPv6 destination",func(r *control.Record){r.Before.IPv6=append(r.Before.IPv6,kernelrules.Rule{Family:kernelrules.V6,Priority:12105,Source:"all",Mark:0x50000,Table:"wgc5"})}},
  {"orphan overlay",func(r *control.Record){r.Before.IPv4[0].Source="192.0.2.99"}},
  {"wrong overlay table",func(r *control.Record){r.Before.IPv4[0].Table="wgc5"}},
  {"duplicate MAC",func(r *control.Record){r.Transition.Previous[1].MAC=r.Transition.Previous[0].MAC}},
  {"duplicate IP",func(r *control.Record){r.Transition.Previous[1].IP=r.Transition.Previous[0].IP}},
  {"foreign guard identity",func(r *control.Record){r.Firewall.After.AffectedMACs[1]="02:00:00:00:00:99"}},
  {"duplicate guard identity",func(r *control.Record){r.Firewall.After.AffectedMACs[1]=r.Firewall.After.AffectedMACs[0]}},
  {"mode outside retirement",func(r *control.Record){r.Retirement=nil;r.Phase="begin"}},
 }{t.Run(tc.name,func(t *testing.T){v:=copyRetirementJournal(t,r);tc.change(&v);if e:=v.Validate();e==nil{t.Fatal("low-level accepted tamper")};if _,_,e:=DecodeExpandedRetirement(v);e==nil{t.Fatal("typed decoder accepted tamper")}})}
 // Low-level coverage alone does not validate full guard rules.
 v:=copyRetirementJournal(t,r)
 v.Firewall.After.Temporary[0].Rules=v.Firewall.After.Temporary[0].Rules[:len(v.Firewall.After.Temporary[0].Rules)-1]
 if e=v.Validate();e!=nil{t.Fatal("expected shape-only validity",e)}
 if _,_,e=DecodeExpandedRetirement(v);e==nil{t.Fatal("typed decoder accepted incomplete guard")}
 // Even a self-consistent low-level label and ledger cannot replace
 // the canonical prior runtime payload and its digest.
 v=copyRetirementJournal(t,r);v.Before.IPv4=nil
 if e=v.Validate();e!=nil{t.Fatal("expected shape-only validity",e)}
 if _,_,e=DecodeExpandedRetirement(v);e==nil{t.Fatal("typed decoder accepted altered prior ledger")}
}

type retirementNoIO struct{calls int}
func(n *retirementNoIO)Run(context.Context,string,...string)(string,error){n.calls++;return "",errors.New("unexpected runner call")}
type retirementNoGate struct{record control.Record;calls int}
func(n *retirementNoGate)Prepare(context.Context)(control.Record,error){return n.record,nil}
func(n *retirementNoGate)Audit(context.Context,control.Record,control.DetachedPlan)error{n.calls++;return errors.New("unexpected audit")}
func(n *retirementNoGate)Verify(context.Context,control.Record)error{n.calls++;return errors.New("unexpected verify")}
func(n *retirementNoGate)Persist(context.Context,control.Record)error{n.calls++;return errors.New("unexpected persist")}
func(n *retirementNoGate)VerifyPrior(context.Context,control.Record)error{n.calls++;return errors.New("unexpected prior verify")}

func TestExpandedRetirementExecutionStillBlocked(t *testing.T){
 ctx:=context.Background()
 for _,overlays:=range []int{1,2}{
  f,p,a,s:=expandedRetirementFixture(t,overlays,true)
  q,e:=PrepareExpandedIdleRelease(p,integrationBoot,a,s,a.LAN,1600);if e!=nil{t.Fatal(e)}
  r,e:=ExpandedRetirementRecord(q.Before,q.After);if e!=nil{t.Fatal(e)}
  io:=&retirementNoIO{};g:=&retirementNoGate{record:r}
  before,e:=f.store.Load(integrationBoot);if e!=nil{t.Fatal(e)}
  if v,e:=f.ctl.Retire(ctx,io,g,false);e==nil||v.Complete||io.calls!=0||g.calls!=0{t.Fatal(v,e)}
  if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal("new expanded journal written",e)}
  r=guardedRetirementJournal(t,r)
  if e=f.ctl.Journal.Save(r);e!=nil{t.Fatal(e)}
  j,e:=f.ctl.Journal.Load();if e!=nil||j==nil{t.Fatal(e)}
  digest,e:=control.RecordFingerprint(*j);if e!=nil{t.Fatal(e)}
  raw,e:=os.ReadFile(f.ctl.Journal.Path);if e!=nil{t.Fatal(e)}
  if v,e:=f.ctl.ResumeRetirementObserved(ctx,io,g,digest);!errors.Is(e,control.ErrRecoveryRequired)||v.Complete{t.Fatal(v,e)}
  for _,observed:=range []bool{false,true}{
   var v control.RetirementRollbackResult
   if observed{v,e=f.ctl.RollbackRetirementObserved(ctx,io,g,digest)}else{v,e=f.ctl.RollbackRetirement(ctx,io,g)}
   if !errors.Is(e,control.ErrRecoveryRequired)||v.Complete||v.Restored{t.Fatal(v,e)}
   if overlays==1&&!strings.Contains(e.Error(),"forward-only"){t.Fatal("wrong refusal",e)}
  }
  if io.calls!=0||g.calls!=0{t.Fatal("expanded execution touched adapters")}
  if got,e:=os.ReadFile(f.ctl.Journal.Path);e!=nil||!bytes.Equal(got,raw){t.Fatal("journal changed",e)}
  if after,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(before,after){t.Fatal("committed state changed",e)}
 }
}

func TestExpandedRetirementSingleNativeJournal(t *testing.T){
 f,files,_,p:=intentExecutionFixture(t)
 a,e:=f.store.Load(integrationBoot);if e!=nil||a==nil{t.Fatal(e)}
 files.raw="<0>Online>192.0.2.10>>WGC1";delete(f.k.nativeBase,"192.0.2.10");f.k.now=1300
 q,e:=PrepareExpandedIdleRelease(p,integrationBoot,*a,discovery.Read(context.Background(),f.k,files,1300),a.LAN,1300);if e!=nil{t.Fatal(e)}
 r,e:=ExpandedRetirementRecord(q.Before,q.After);if e!=nil||r.RetirementMode!=control.RetirementForwardOnly||len(r.Before.IPv4)!=0||len(r.Before.IPv6)!=1{t.Fatal(r,e)}
 r.RetirementMode=""
 if e=r.Validate();e==nil{t.Fatal("native-only accepted as legacy")}
 // A noncanonical idle record is not a valid target.
 b:=q.After;b.CommittedUnix=q.Before.CommittedUnix-1
 if _,e=ExpandedRetirementRecord(q.Before,b);e==nil{t.Fatal("clock regression accepted")}
}

func TestDoctorExpandedRetirementModeIsReadOnly(t *testing.T){
 ctx:=context.Background();f,files,_,p,a:=removalFixture(t)
 files.raw="<0>Online>192.0.2.10>>WGC1<0>Other>192.0.2.11>>WGC2"
 delete(f.k.nativeBase,"192.0.2.11");f.k.now=1900
 s:=discovery.Read(ctx,f.k,files,1900)
 q,e:=PrepareExpandedIdleRelease(p,integrationBoot,a,s,a.LAN,1900);if e!=nil{t.Fatal(e)}
 r,e:=ExpandedRetirementRecord(q.Before,q.After);if e!=nil{t.Fatal(e)}
 if e=f.ctl.Journal.Save(r);e!=nil{t.Fatal(e)}
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil{t.Fatal(e)}
 digest,e:=control.RecordFingerprint(*j);if e!=nil{t.Fatal(e)}
 raw,e:=os.ReadFile(f.ctl.Journal.Path);if e!=nil{t.Fatal(e)}
 n:=f.k.writes
 v:=doctor.Read(ctx,f.k,files,doctor.Paths{State:f.store.Path,Journal:f.ctl.Journal.Path,Hooks:f.gate.Hooks},f.k.now)
 if v.ChecksPassed||v.ApplyEnabled||v.RetirementMode!=control.RetirementForwardOnly||v.JournalFingerprint!=digest||!strings.Contains(strings.Join(v.Issues,";"),"expanded retirement evidence present")||f.k.writes!=n{t.Fatal(v)}
 if got,e:=os.ReadFile(f.ctl.Journal.Path);e!=nil||!bytes.Equal(got,raw){t.Fatal("doctor changed journal",e)}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&a){t.Fatal("doctor changed state",e)}
}
