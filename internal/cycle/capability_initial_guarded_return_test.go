package cycle

import (
 "bytes"
 "context"
 "fmt"
 "os"
 "reflect"
 "strings"
 "testing"
 "time"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

func initialGuardedReturnFixture(t *testing.T,guards int)(control.CapabilityJournal,MetadataGate,config.AdaptiveProfile,*capabilityNativeFake,*capabilityNativeFiles,control.Controller,string,string){
 t.Helper()
 _,g,p,f,files,c,d:=initialNativeScopeFixture(t)
 ctx:=context.Background()
 lock,err:=runlock.Acquire(c.LockPath);if err!=nil{t.Fatal(err)};defer lock.Release()
 f.raw[2]+="-A FORWARD -j RETURN\n";f.raw[3]+="-A FORWARD -j RETURN\n"
 sim:=&capabilityStageGuardSim{capabilityKernelFake:f.capabilityKernelFake,journal:c.Journal}
 g.Runner=&initialDetachedDriverSim{f,sim}
 for i:=0;i<5;i++{
  if _,err=g.stageInitialCapabilityOneLocked(ctx,c,p,d);err!=nil{t.Fatal(err)}
  d=initialDetachedDriverFingerprint(t,c)
 }
 for i:=0;i<=guards;i++{
  if _,err=g.guardInitialCapabilityOneLocked(ctx,c,p,d);err!=nil{t.Fatal(err)}
  d=initialDetachedDriverFingerprint(t,c)
 }
 j,err:=c.Journal.LoadCapability();if err!=nil||j==nil{t.Fatal(err)}
 z:=initialReturnZeroIntentFixture(t,f,files)
 g.Runner=f
 return *j,g,p,f,files,c,d,z
}

func initialReturnZeroIntentFixture(t *testing.T,f *capabilityNativeFake,files *capabilityNativeFiles)string{
 t.Helper()
 ctx:=context.Background()
 // Model explicit operator deselection; the observer never changes it.
 files.director=strings.ReplaceAll(files.director,"<1>","<0>")
 f.raw[0]="0: from all lookup local\n32766: from all lookup main\n"
 f.values["ip -6 route show table main"]="default dev ppp0\n2001:db8:1::/64 dev br0 proto kernel"
 for _,ip:=range []string{"192.0.2.10","192.0.2.11"}{
  f.values["ip -4 route get 1.1.1.1 from "+ip+" iif br0"]="1.1.1.1 dev ppp0"
 }
 for _,ip:=range []string{"2001:db8:1::10","2001:db8:1::11"}{
  f.values["ip -6 route get 2606:4700:4700::1111 from "+ip+" iif br0 mark 0x0"]="2606:4700:4700::1111 dev ppp0"
 }
 s:=discovery.Read(ctx,f,files,200)
 if !s.ObservationComplete||s.IntentFingerprint==""{t.Fatal(s)}
 f.discoveries=0
 return s.IntentFingerprint
}
func TestInitialGuardedReturnBoundReadOnly(t *testing.T){
 for _,guards:=range []int{1,2}{
  t.Run(fmt.Sprint(guards),func(t *testing.T){
   j,g,p,f,_,c,d,z:=initialGuardedReturnFixture(t,guards)
   lock,err:=runlock.Acquire(c.LockPath);if err!=nil{t.Fatal(err)};defer lock.Release()
   raw,err:=os.ReadFile(c.Journal.Path);if err!=nil{t.Fatal(err)}
   before:=f.raw
   fp,err:=p.Fingerprint();if err!=nil{t.Fatal(err)}
   calls:=0
   got,err:=g.inspectInitialGuardedReturnLocked(context.Background(),c,p,d,z,"1.1.1.1","2606:4700:4700::1111",func(_ context.Context,expected,side string)(CapabilityIndependentEvidence,error){
    calls++
    if expected!=d||side!=initialNativeReturnSide{t.Fatal("incorrect independent scope")}
    return CapabilityIndependentEvidence{JournalFingerprint:d,ActiveSide:side,BootID:j.Identity.BootID,IntentFingerprint:z,ProfileFingerprint:fp,ObservedUnix:200,ScopeComplete:true,PathSafe:true},nil
   },10)
   if err!=nil||!got.Routes.Complete||got.Routes.ApplyEnabled||len(got.Routes.Devices)!=2||got.Guard4!=runtime.CapabilityGuardAttached||(got.Guard6==runtime.CapabilityGuardAttached)!=(guards==2)||calls!=1||f.discoveries!=2{t.Fatal(got,err,calls,f.discoveries)}
   after,err:=os.ReadFile(c.Journal.Path);if err!=nil||!bytes.Equal(raw,after)||!reflect.DeepEqual(before,f.raw){t.Fatal("observer mutated state",err)}
   if _,err=os.Lstat(g.Store.Path);!os.IsNotExist(err){t.Fatal("committed entry appeared")}
  })
 }
}
func TestInitialGuardedReturnRefusesUnsafeEvidence(t *testing.T){
 for _,name:=range []string{"no_guard","selected","empty_intent","wrong_zero","wan6_missing","wrong_route","native_selector","neighbor","legacy","lost_guard","reserved","missing_reader","scope","path","old_intent","wrong_digest","wrong_side","boot","profile","stale","future","callback_error","route_drift","kernel_drift","intent_drift","state_drift","journal_drift","clock","canceled"}{
  t.Run(name,func(t *testing.T){
   guards:=2;if name=="no_guard"{guards=0}
   j,g,p,f,files,c,d,z:=initialGuardedReturnFixture(t,guards)
   lock,err:=runlock.Acquire(c.LockPath);if err!=nil{t.Fatal(err)};defer lock.Release()
   ctx,cancel:=context.WithCancel(context.Background());defer cancel()
   fp,err:=p.Fingerprint();if err!=nil{t.Fatal(err)}
   v:=CapabilityIndependentEvidence{JournalFingerprint:d,ActiveSide:initialNativeReturnSide,BootID:j.Identity.BootID,IntentFingerprint:z,ProfileFingerprint:fp,ObservedUnix:200,ScopeComplete:true,PathSafe:true}
   switch name{
   case "selected":files.director=strings.ReplaceAll(files.director,"<0>","<1>")
   case "empty_intent":files.director=""
   case "wrong_zero":z="wrong"
   case "wan6_missing":f.values["ip -6 route show table main"]="2001:db8:1::/64 dev br0 proto kernel"
   case "wrong_route":f.values["ip -6 route get 2606:4700:4700::1111 from 2001:db8:1::11 iif br0 mark 0x0"]="2606:4700:4700::1111 dev wgc2 table wgc2"
   case "native_selector":f.raw[0]+="10001: from 192.0.2.10 lookup wgc1\n"
   case "neighbor":f.values["ip -6 neigh show dev br0"]="2001:db8:1::10 lladdr 02:00:00:00:00:10 DELAY"
   case "legacy":files.hook="mwg6"
   case "lost_guard":f.raw[3]=strings.Replace(f.raw[3],"-A FORWARD -j NX6TX\n","",1)
   case "reserved":f.raw[1]+="12101: from all fwmark 0x10000/0xf0000 lookup wgc1\n"
   case "scope":v.ScopeComplete=false
   case "path":v.PathSafe=false;v.ContainmentSafe=true
   case "old_intent":record,e:=runtime.DecodeCapabilityRecord(j.After);if e!=nil{t.Fatal(e)};v.IntentFingerprint=record.IntentFingerprint
   case "wrong_digest":v.JournalFingerprint="wrong"
   case "wrong_side":v.ActiveSide="initial_absent"
   case "boot":v.BootID="wrong"
   case "profile":v.ProfileFingerprint="wrong"
   case "stale":v.ObservedUnix=199
   case "future":v.ObservedUnix=201
   case "clock":g.Clock=func()time.Time{return time.Unix(199,0)}
   case "canceled":cancel()
   }
   var reader CapabilityIndependentReader=func(context.Context,string,string)(CapabilityIndependentEvidence,error){
    switch name{
    case "callback_error":return v,fmt.Errorf("proof unavailable")
    case "route_drift":f.values["ip -4 route get 1.1.1.1 from 192.0.2.11 iif br0"]="1.1.1.1 dev wgc2 table wgc2"
    case "kernel_drift":f.raw[4]+="-A PREROUTING -j MARK --set-xmark 0x2/0x2\n"
    case "intent_drift":files.director+="<0>Other>192.0.2.99>>WGC1"
    case "state_drift":if e:=os.WriteFile(g.Store.Path,j.After,0600);e!=nil{return v,e}
    case "journal_drift":
     j.UpdatedUnix++
     raw,e:=control.EncodeCapabilityJournal(j);if e!=nil{return v,e};if e=os.WriteFile(c.Journal.Path,raw,0600);e!=nil{return v,e}
    }
    return v,nil
   }
   if name=="missing_reader"{reader=nil}
   got,err:=g.inspectInitialGuardedReturnLocked(ctx,c,p,d,z,"1.1.1.1","2606:4700:4700::1111",reader,10)
   if err==nil||!reflect.DeepEqual(got,initialGuardedReturnObservation{}){t.Fatal("unsafe return observation",got,err)}
   if _,err=os.Lstat(c.Journal.Path);err!=nil{t.Fatal("journal removed",err)}
  })
 }
}
