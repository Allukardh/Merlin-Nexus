package cycle

import (
 "context"
 "errors"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

func TestManualConfirmationAdmissionBeforeAdapters(t *testing.T){
 ctx:=context.Background()
 f,files,g,p,prior:=partialProofFixture(t,true)
 obs,_:=manualBoundaryEvidence(t,ctx,g,f.ctl,p,SelectManualPartialInitial)
 raw:=files.raw;n:=f.k.writes
 good:=ManualPartialConfirmation{Operation:ManualPartialForwardStart,Fingerprint:obs.Fingerprint,AcknowledgeFreshProofRequired:true,AcknowledgeNativeSelectionUnchanged:true}
 lock,e:=runlock.Acquire(f.ctl.LockPath);if e!=nil{t.Fatal(e)}
 bad:=[]ManualPartialConfirmation{{},good,good,good,good}
 bad[1].AcknowledgeFreshProofRequired=false
 bad[2].AcknowledgeNativeSelectionUnchanged=false
 bad[3].Operation=ManualPartialReverseStart
 bad[4].Fingerprint="stale"
 for _,v:=range bad{
  out,e:=g.ExecuteManualPartial(ctx,f.ctl,p,v,obs.Evidence,obs.Fingerprint)
  if e==nil||errors.Is(e,runlock.ErrBusy)||!reflect.DeepEqual(out,ManualPartialResult{})||f.k.writes!=n{t.Fatal(out,e)}
 }
 if out,e:=g.ExecuteManualPartial(ctx,f.ctl,p,good,obs.Evidence,obs.Fingerprint);!errors.Is(e,runlock.ErrBusy)||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
 if e=lock.Release();e!=nil{t.Fatal(e)}
 if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal(j,e)}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
 // A successful offline confirmation does not waive native reproof.
 if e=ValidateManualPartialConfirmation(obs.Evidence,obs.Fingerprint,good);e!=nil{t.Fatal(e)}
 files.raw=raw+"<0>Other>192.0.2.99>>WGC3"
 out,e:=g.ExecuteManualPartial(ctx,f.ctl,p,good,obs.Evidence,obs.Fingerprint)
 if e==nil||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
 if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal(j,e)}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
 files.raw=raw
 out,e=g.ExecuteManualPartial(ctx,f.ctl,p,good,obs.Evidence,obs.Fingerprint)
 if e!=nil||!out.Complete||out.Forward==nil||!out.Forward.Committed||out.Reverse!=nil||files.raw!=raw{t.Fatal(out,e)}
}
