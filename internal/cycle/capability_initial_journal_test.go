package cycle

import (
 "bytes"
 "context"
 "os"
 "path/filepath"
 "reflect"
 "testing"
 "time"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

func initialCapabilityJournalFixture(t *testing.T) (CapabilityRecoveryReader, control.CapabilityJournal, string) {
 t.Helper()
 p,err:=config.Adaptive("balanced");if err!=nil{t.Fatal(err)}
 s,c:=initialPlanFixture()
 record,_,err:=prepareCapabilityBootstrap(p,integrationBoot,s,c,1000);if err!=nil{t.Fatal(err)}
 j,err:=PrepareInitialCapabilityJournal(record);if err!=nil{t.Fatal(err)}
 d,err:=control.CapabilityJournalFingerprint(j);if err!=nil{t.Fatal(err)}
 dir:=t.TempDir();if err=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
 r:=CapabilityRecoveryReader{Controller:control.Controller{LockPath:filepath.Join(dir,"lock"),Journal:control.Store{Path:filepath.Join(dir,"transaction.json")}},Committed:runtime.Store{Path:filepath.Join(dir,"committed.json")}}
 return r,j,d
}

func TestInitialCapabilityPreparationAbsentAndHeld(t *testing.T) {
 r,j,d:=initialCapabilityJournalFixture(t)
 if !j.Identity.BeforeAbsent||j.Identity.BeforeDigest!=""||string(j.Before)!="null"||string(j.Envelope)!="null"||j.EnvelopeDigest!=""||len(j.Firewall.Before)!=0{t.Fatal("fabricated prior",j)}
 ctx:=context.Background()
 got,err:=createCapabilityJournalFile(ctx,r,j,d)
 if err!=nil||!reflect.DeepEqual(got,j){t.Fatal(got,err)}
 raw,err:=os.ReadFile(r.Controller.Journal.Path);if err!=nil{t.Fatal(err)}
 want,err:=control.EncodeCapabilityJournal(j);if err!=nil||!bytes.Equal(raw,want){t.Fatal(err)}
 fi,err:=os.Lstat(r.Controller.Journal.Path);if err!=nil||fi.Mode().Perm()!=0600{t.Fatal("journal mode",err)}
 if _,err=os.Lstat(r.Committed.Path);!os.IsNotExist(err){t.Fatal("fabricated committed state",err)}
 if _,err=createCapabilityJournalFile(ctx,r,j,d);err==nil{t.Fatal("journal overwritten")}
 if ValidateCapabilityJournal(j)==nil{t.Fatal("ordinary validator admitted initial")}
 if _,err=AdvanceCapabilityJournal(j,d,CapabilityJournalStep{Kind:"stage",Name:"NX4FA",Status:"started"},1001);err==nil{t.Fatal("ordinary stage admitted")}
 f:=&capabilityKernelFake{}
 if _,err=InspectCapabilityKernel(ctx,f,j);err==nil||f.calls!=0{t.Fatal("ordinary kernel inspection reached",err)}
 if _,err=r.Observe(d,func()(runtime.CapabilityRecoveryObservation,error){t.Fatal("ordinary recovery audit reached");return runtime.CapabilityRecoveryObservation{},nil},1001,10);err==nil{t.Fatal("ordinary recovery admitted")}
 if _,err=r.Controller.Journal.Load();err==nil{t.Fatal("legacy journal load accepted initial")}
 p,_:=config.Adaptive("balanced")
 g:=MetadataGate{Runner:f,Files:capabilityStartupBoot{j.Identity.BootID},Store:r.Committed,Hooks:"unused",Clock:func()time.Time{return time.Unix(1001,0)}}
 state,err:=g.InspectLifecycle(ctx,r.Controller,p)
 if err!=nil||state.Proposal.Action!="blocked"||state.Proposal.ApplyEnabled||state.Proposal.NeedsSample||state.PendingDigest!=d||state.PendingPhase!=j.Phase||state.CommittedDigest!=""||f.calls!=0{t.Fatal(state,err)}
 after,err:=os.ReadFile(r.Controller.Journal.Path);if err!=nil||!bytes.Equal(after,raw){t.Fatal("journal changed",err)}
 if _,err=os.Lstat(r.Committed.Path);!os.IsNotExist(err){t.Fatal("committed file created",err)}
 // Even the exact proposed successor is unexpected at this preparation
 // boundary; there is no authorized writer yet.
 if err=os.WriteFile(r.Committed.Path,j.After,0600);err!=nil{t.Fatal(err)}
 if _,err=g.InspectLifecycle(ctx,r.Controller,p);err==nil{t.Fatal("premature committed file accepted")}
}

func TestInitialCapabilityPreparationRejectsConflicts(t *testing.T) {
 for _,name:=range []string{"existing_state","null_state","dangling_state","existing_journal","stale","busy","canceled","public_parent","path_alias","tampered_plan","tampered_clock","ordinary_phase","receipt","fake_prior"} {
  t.Run(name,func(t *testing.T){
   r,j,d:=initialCapabilityJournalFixture(t)
   ctx,cancel:=context.WithCancel(context.Background());defer cancel()
   switch name {
   case "existing_state":if err:=os.WriteFile(r.Committed.Path,j.After,0600);err!=nil{t.Fatal(err)}
   case "null_state":if err:=os.WriteFile(r.Committed.Path,[]byte("null"),0600);err!=nil{t.Fatal(err)}
   case "dangling_state":if err:=os.Symlink(filepath.Join(filepath.Dir(r.Committed.Path),"missing"),r.Committed.Path);err!=nil{t.Fatal(err)}
   case "existing_journal":if err:=os.WriteFile(r.Controller.Journal.Path,[]byte("{}"),0600);err!=nil{t.Fatal(err)}
   case "stale":d="wrong"
   case "busy":l,err:=runlock.Acquire(r.Controller.LockPath);if err!=nil{t.Fatal(err)};defer l.Release()
   case "canceled":cancel()
   case "public_parent":if err:=os.Chmod(filepath.Dir(r.Committed.Path),0755);err!=nil{t.Fatal(err)}
   case "path_alias":r.Committed.Path=r.Controller.Journal.Path
   case "tampered_plan":j.Firewall.After.AffectedMACs=j.Firewall.After.AffectedMACs[:1]
   case "tampered_clock":j.UpdatedUnix++
   case "ordinary_phase":j.Phase="capability_prepare"
   case "receipt":j.Stages=[]control.StageEvidence{{Name:"NX4FA",Status:"started"}}
   case "fake_prior":j.Before=[]byte("{}")
   }
   // For structurally valid tampering use the new fingerprint so the
   // canonical reconstruction, not just the stale digest, rejects it.
   if name=="tampered_plan"||name=="tampered_clock"{var err error;d,err=control.CapabilityJournalFingerprint(j);if err!=nil{t.Fatal(err)}}
   beforeJ,_:=os.ReadFile(r.Controller.Journal.Path);beforeS,_:=os.ReadFile(r.Committed.Path)
   got,err:=createCapabilityJournalFile(ctx,r,j,d)
   if err==nil||!reflect.DeepEqual(got,control.CapabilityJournal{}){t.Fatal("invalid initial preparation accepted",got,err)}
   afterJ,_:=os.ReadFile(r.Controller.Journal.Path);afterS,_:=os.ReadFile(r.Committed.Path)
   if !bytes.Equal(beforeJ,afterJ)||!bytes.Equal(beforeS,afterS){t.Fatal("evidence modified")}
   if name=="dangling_state"{fi,err:=os.Lstat(r.Committed.Path);if err!=nil||fi.Mode()&os.ModeSymlink==0{t.Fatal("symlink lost",err)}}
  })
 }
}
