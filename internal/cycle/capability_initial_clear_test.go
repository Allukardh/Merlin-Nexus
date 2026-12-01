package cycle

import (
 "context"
 "errors"
 "fmt"
 "os"
 "testing"
 "time"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

// Complete cancellation through the real detached driver boundary and
// existing fake kernel; never create a committed record.
func initialClearFixture(t *testing.T,count int)(control.CapabilityJournal,MetadataGate,config.AdaptiveProfile,*capabilityNativeFake,*capabilityNativeFiles,control.Controller,string){
 t.Helper()
 j,g,p,f,files,c,d:=initialNativeScopeFixture(t)
 ctx:=context.Background()
 l,err:=runlock.Acquire(c.LockPath);if err!=nil{t.Fatal(err)};defer l.Release()
 all:=append(append([]firewall.Chain(nil),j.Firewall.After.Final...),j.Firewall.After.Temporary...)
 s:=&capabilityStageGuardSim{capabilityKernelFake:f.capabilityKernelFake,journal:c.Journal}
 x:=&capabilityCleanupSim{capabilityKernelFake:f.capabilityKernelFake,journal:c.Journal,chains:all}
 g.Runner=&initialCancelSim{&initialDetachedDriverSim{f,s},x}
 for i:=0;i<count;i++{
  if _,err=g.stageInitialCapabilityOneLocked(ctx,c,p,d);err!=nil{t.Fatal(err)}
  d=initialDetachedDriverFingerprint(t,c)
 }
 g.Clock=func()time.Time{return time.Unix(1000,0)}
 for i:=0;i<=count;i++{
  done,err:=g.cancelInitialDetachedOneLocked(ctx,c,p,d)
  if err!=nil||done!=(i==count){t.Fatal(i,done,err)}
  d=initialDetachedDriverFingerprint(t,c)
 }
 current,err:=c.Journal.LoadCapability();if err!=nil||current==nil{t.Fatal(err)}
 // Final clear must be read-only with respect to the kernel. Reuse the
 // native observation fake, which rejects unrecognized mutation commands.
 g.Runner=f
 return *current,g,p,f,files,c,d
}

func TestInitialCancellationClearAllPrefixes(t *testing.T){
 for count:=0;count<=5;count++{
  t.Run(fmt.Sprint(count),func(t *testing.T){
   _,g,p,_,_,c,d:=initialClearFixture(t,count)
   l,err:=runlock.Acquire(c.LockPath);if err!=nil{t.Fatal(err)};defer l.Release()
   clear:=func()error{return g.clearInitialCancellationLocked(context.Background(),c,p,d,nil)}
   if err=clear();err!=nil{t.Fatal(err)}
   for _,path:=range []string{g.Store.Path,c.Journal.Path}{
    if _,err=os.Lstat(path);!os.IsNotExist(err){t.Fatal("unexpected state",path,err)}
   }
   if err=clear();err==nil{t.Fatal("blind second clear accepted")}
  })
 }
}
func TestInitialCancellationClearInterruption(t *testing.T){
 for _,fault:=range []string{"before_remove","after_remove"}{
  t.Run(fault,func(t *testing.T){
   _,g,p,_,_,c,d:=initialClearFixture(t,2)
   l,err:=runlock.Acquire(c.LockPath);if err!=nil{t.Fatal(err)};defer l.Release()
   injected:=errors.New("injected initial clear interruption")
   clear:=func()error{return g.clearInitialCancellationLocked(context.Background(),c,p,d,func(at string)error{if at==fault{return injected};return nil})}
   if err=clear();!errors.Is(err,injected){t.Fatal(err)}
   if fault=="before_remove"{
    if initialDetachedDriverFingerprint(t,c)!=d{t.Fatal("journal changed")}
    if err=g.clearInitialCancellationLocked(context.Background(),c,p,d,nil);err!=nil{t.Fatal(err)}
   }
   if _,err=os.Lstat(c.Journal.Path);!os.IsNotExist(err){t.Fatal("journal remains",err)}
   if _,err=os.Lstat(g.Store.Path);!os.IsNotExist(err){t.Fatal("state created",err)}
   if err=g.clearInitialCancellationLocked(context.Background(),c,p,d,nil);err==nil{t.Fatal("blind retry")}
  })
 }
}
func TestInitialCancellationClearRefusesConflicts(t *testing.T){
 for _,name:=range []string{"incomplete","recreated","stale_digest","boot","state","symlink","scope_drift","journal_drift","state_drift","clock","canceled"}{
  t.Run(name,func(t *testing.T){
   j,g,p,f,files,c,d:=initialClearFixture(t,2)
   ctx,cancel:=context.WithCancel(context.Background());defer cancel()
   l,err:=runlock.Acquire(c.LockPath);if err!=nil{t.Fatal(err)};defer l.Release()
   switch name{
   case "incomplete":
    j.Cleanup=j.Cleanup[:1]
    chain:=j.Firewall.After.Final[1]
    capabilityRemoveFixtureChain(f.capabilityKernelFake,chain,true,len(chain.Rules))
    raw,e:=control.EncodeCapabilityJournal(j);if e!=nil{t.Fatal(e)}
    if err=os.WriteFile(c.Journal.Path,raw,0600);err!=nil{t.Fatal(err)}
    d=initialDetachedDriverFingerprint(t,c)
   case "recreated":capabilityRemoveFixtureChain(f.capabilityKernelFake,j.Firewall.After.Final[0],true,0)
   case "stale_digest":d="wrong"
   case "boot":files.boot="aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
   case "state":if err=os.WriteFile(g.Store.Path,j.After,0600);err!=nil{t.Fatal(err)}
   case "symlink":if err=os.Symlink(g.Store.Path+".missing",g.Store.Path);err!=nil{t.Fatal(err)}
   case "clock":g.Clock=func()time.Time{return time.Unix(999,0)}
   case "canceled":cancel()
   }
   err=g.clearInitialCancellationLocked(ctx,c,p,d,func(at string)error{
    if at!="before_remove"{return nil}
    switch name{
    case "scope_drift":f.raw[4]+="-A PREROUTING -j MARK --set-xmark 0x2/0x2\n"
    case "journal_drift":
     j.UpdatedUnix++
     raw,e:=control.EncodeCapabilityJournal(j);if e!=nil{return e}
     return os.WriteFile(c.Journal.Path,raw,0600)
    case "state_drift":return os.WriteFile(g.Store.Path,j.After,0600)
    }
    return nil
   })
   if err==nil{t.Fatal("unsafe initial clear admitted")}
   if _,err=os.Lstat(c.Journal.Path);err!=nil{t.Fatal("journal lost",err)}
  })
 }
}
