package cycle

import(
 "context"
 "errors"
 "encoding/json"
 "os"
 "bytes"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

func TestPendingExpandedRetirementStageMatrix(t *testing.T){
 ctx:=context.Background()
 f,files,g,p,a:=removalFixture(t)
 files.raw="<0>Online>192.0.2.10>>WGC1<0>Other>192.0.2.11>>WGC2"
 delete(f.k.nativeBase,"192.0.2.11");f.k.now=1900
 v,e:=g.InspectExpandedRetirement(ctx,f.ctl,p);if e!=nil||v.Record==nil{t.Fatal(v,e)}
 j:=*v.Record
 _,b,e:=DecodeExpandedRetirement(j);if e!=nil{t.Fatal(e)}
 r:=&retirementProofRunner{k:f.k};g.Runner=r
 d:=firewall.Driver{Runner:f.k}
 check:=func(phase,side string,ok bool){
  t.Helper()
  j.Phase=phase
  if e:=f.ctl.Journal.Save(j);e!=nil{t.Fatal(e)}
  pending,e:=f.ctl.Journal.Load();if e!=nil||pending==nil{t.Fatal(e)}
  x,e:=control.RecordFingerprint(*pending);if e!=nil{t.Fatal(e)}
  raw,e:=os.ReadFile(f.ctl.Journal.Path);if e!=nil{t.Fatal(e)}
  st,e:=f.store.Load(integrationBoot);if e!=nil{t.Fatal(e)}
  n:=f.k.writes;r.calls=nil
  out,e:=g.InspectPendingExpandedRetirement(ctx,f.ctl,p,x)
  if ok{
   if e!=nil||!out.EvidenceComplete||out.ApplyEnabled||out.CommittedSide!=side||out.Phase!=phase||out.JournalFingerprint!=x||out.Mode!=control.RetirementForwardOnly{t.Fatal(out,e)}
  }else if !errors.Is(e,control.ErrRecoveryRequired)||out.EvidenceComplete||out.ApplyEnabled{t.Fatal(out,e)}
  if f.k.writes!=n{t.Fatal("inspection wrote kernel")}
  if got,e:=os.ReadFile(f.ctl.Journal.Path);e!=nil||!bytes.Equal(raw,got){t.Fatal("inspection wrote journal",e)}
  if got,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,got){t.Fatal("inspection wrote state",e)}
 }
 check("retire_prepare","before",true)
 // Simulate confirmed stage creation and guard attachment. These are
 // fixture writes, not the expanded executor (which remains disabled).
 for _,c:=range j.Firewall.After.Temporary{
  created,e:=d.StageTracked(ctx,c);if e!=nil||!created{t.Fatal(e)}
  j.Stages=append(j.Stages,control.StageEvidence{Name:c.Name,Status:"created_complete"})
 }
 check("retire_guard","before",true)
 c0,c1:=j.Firewall.After.Temporary[0],j.Firewall.After.Temporary[1]
 if e=d.AttachFirst(ctx,c0);e!=nil{t.Fatal(e)}
 check("retire_guard","before",false) // no receipt, do not adopt
 j.Retirement.Guards=append(j.Retirement.Guards,control.StageEvidence{Name:c0.Name,Status:"attached"})
 check("retire_guard","before",true)
 j.Retirement.Guards=append(j.Retirement.Guards,control.StageEvidence{Name:c1.Name,Status:"started"})
 if e=d.AttachFirst(ctx,c1);e!=nil{t.Fatal(e)}
 check("retire_guard","before",true)
 j.Retirement.Guards[1].Status="attached"
 check("retire_rules","before",true)
 for n:=range f.k.rules["-4"]{delete(f.k.rules["-4"],n)}
 check("retire_rules","before",true)
 f.k.rules["-6"][12105]=[]string{"from","all","fwmark","0x50000/0xf0000","lookup","wgc5"}
 check("retire_rules","before",false)
 delete(f.k.rules["-6"],12105)
 if e=d.Detach(ctx,c1);e!=nil{t.Fatal(e)}
 check("retire_rules","before",false)
 if e=d.AttachFirst(ctx,c1);e!=nil{t.Fatal(e)}
 for n:=range f.k.rules["-6"]{delete(f.k.rules["-6"],n)}
 check("retire_detach","before",true)
 for _,c:=range a.Kernel.Chains{if e=d.Detach(ctx,c);e!=nil{t.Fatal(e)}}
 check("retire_verify","before",true)
 check("retire_persist","before",true)
 check("retire_release","before",false)
 if e=f.store.Save(b,integrationBoot);e!=nil{t.Fatal(e)}
 check("retire_verify","after",false)
 check("retire_persist","after",true)
 check("retire_release","after",true)
 if e=d.Detach(ctx,c0);e!=nil{t.Fatal(e)}
 check("retire_release","after",true)
 if e=d.Detach(ctx,c1);e!=nil{t.Fatal(e)}
 check("retire_cleanup","after",true)
 if e=d.RemoveDetached(ctx,a.Kernel.Chains[0]);e!=nil{t.Fatal(e)}
 check("retire_cleanup","after",true)
 // The observer has not been connected to either existing writer.
 n:=f.k.writes
 if _,e=g.Retire(ctx,f.ctl,p,true);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("expanded writer enabled",e)}
}

func TestPendingExpandedRetirementObservedIdentity(t *testing.T){
 ctx:=context.Background();f,files,g,p,_:=removalFixture(t)
 files.raw="<0>Online>192.0.2.10>>WGC1<0>Other>192.0.2.11>>WGC2"
 delete(f.k.nativeBase,"192.0.2.11");f.k.now=1900
 v,e:=g.InspectExpandedRetirement(ctx,f.ctl,p);if e!=nil||v.Record==nil{t.Fatal(v,e)}
 if e=f.ctl.Journal.Save(*v.Record);e!=nil{t.Fatal(e)}
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil{t.Fatal(e)}
 x,e:=control.RecordFingerprint(*j);if e!=nil{t.Fatal(e)}
 r:=&retirementProofRunner{k:f.k};g.Runner=r
 n:=f.k.writes
 if out,e:=g.InspectPendingExpandedRetirement(ctx,f.ctl,p,"wrong");!errors.Is(e,control.ErrRecoveryRequired)||out.EvidenceComplete||len(r.calls)!=0{t.Fatal(out,e,r.calls)}
 l,e:=runlock.Acquire(f.ctl.LockPath);if e!=nil{t.Fatal(e)}
 if out,e:=g.InspectPendingExpandedRetirement(ctx,f.ctl,p,x);e==nil||out.EvidenceComplete||len(r.calls)!=0{t.Fatal(out,e,r.calls)}
 if e=l.Release();e!=nil{t.Fatal(e)}
 j.UpdatedUnix++
 raw,e:=json.Marshal(j);if e!=nil{t.Fatal(e)}
 if e=os.WriteFile(f.ctl.Journal.Path,raw,0600);e!=nil{t.Fatal(e)}
 if out,e:=g.InspectPendingExpandedRetirement(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||out.EvidenceComplete||len(r.calls)!=0{t.Fatal(out,e,r.calls)}
 fresh,e:=control.RecordFingerprint(*j);if e!=nil{t.Fatal(e)}
 if out,e:=g.InspectPendingExpandedRetirement(ctx,f.ctl,p,fresh);e!=nil||!out.EvidenceComplete||f.k.writes!=n{t.Fatal(out,e)}
}
