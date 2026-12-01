package cycle

import (
 "bytes"
 "context"
 "os"
 "path/filepath"
 "reflect"
 "strings"
 "testing"
 "time"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

func initialNativeScopeFixture(t *testing.T)(control.CapabilityJournal,MetadataGate,config.AdaptiveProfile,*capabilityNativeFake,*capabilityNativeFiles,control.Controller,string){
 t.Helper()
 _,g,p,f,files:=capabilityNativeFixture(t,false)
 f.capabilityKernelFake=capabilityKernelFixture(control.CapabilityJournal{},false,false,false)
 f.raw[0]+="10001: from 192.0.2.10 lookup wgc1\n10002: from 192.0.2.11 lookup wgc2\n"
 f.raw[4]+="-A PREROUTING -j MARK --set-xmark 0x1/0x1\n"
 f.values["ip -6 route show table main"]="2001:db8:1::/64 dev br0 proto kernel"
 f.values["ip -6 route show table wgc1"]="2000::/4 dev wgc1\n3000::/4 dev wgc1"
 f.values["ip -6 neigh show dev br0"]="2001:db8:1::10 lladdr 02:00:00:00:00:10 DELAY\n2001:db8:1::11 lladdr 02:00:00:00:00:11 PROBE"
 s:=discovery.ReadWithoutRequiredWAN6(context.Background(),f,files,200)
 if !s.ObservationComplete||!s.NeighborsRead{t.Fatal(s)}
 var in routing.CapabilityInput
 for _,h:=range s.Inventory.Hosts{
  m,err:=normalizedMAC(h.MAC);if err!=nil{t.Fatal(err)}
  in.Devices=append(in.Devices,routing.CapabilityRequest{Assignment:routing.Assignment{IP:h.IPv4,MAC:m,Destination:h.Interface},Base:h.Interface,IPv6:routing.IPv6Forward})
 }
 fp,err:=p.Fingerprint();if err!=nil{t.Fatal(err)}
 record,_,err:=runtime.PrepareInitialCapabilityRecord(files.boot,s.IntentFingerprint,p.Name,fp,in,firewall.LAN{Interface:"br0",Local4:[]string{"192.0.2.0/24"},Local6:[]string{"2001:db8:1::/64"}},190,200)
 if err!=nil{t.Fatal(err)}
 j,err:=PrepareInitialCapabilityJournal(record);if err!=nil{t.Fatal(err)}
 d,err:=control.CapabilityJournalFingerprint(j);if err!=nil{t.Fatal(err)}
 dir:=t.TempDir();if err=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
 c:=control.Controller{LockPath:filepath.Join(dir,"lock"),Journal:control.Store{Path:filepath.Join(dir,"transaction.json")}}
 g.Store=runtime.Store{Path:filepath.Join(dir,"committed.json")}
 if _,err=createCapabilityJournalFile(context.Background(),CapabilityRecoveryReader{Controller:c,Committed:g.Store},j,d);err!=nil{t.Fatal(err)}
 f.discoveries,f.calls,f.commands=0,0,0
 return j,g,p,f,files,c,d
}

func TestInitialNativeScopeReadOnlyEmptyOwnedPolicy(t *testing.T){
 j,g,p,f,_,c,d:=initialNativeScopeFixture(t)
 l,err:=runlock.Acquire(c.LockPath);if err!=nil{t.Fatal(err)};defer l.Release()
 before,err:=os.ReadFile(c.Journal.Path);if err!=nil{t.Fatal(err)}
 got,err:=g.inspectInitialCapabilityPreparationLocked(context.Background(),c,p,d)
 if err!=nil||got.ActiveSide!="initial_absent"||got.BootID!=j.Identity.BootID||got.ObservedUnix!=200||got.captureDigest==([32]byte{})||f.discoveries!=2||f.calls!=24{t.Fatal(got,err,f.discoveries,f.calls)}
 after,err:=os.ReadFile(c.Journal.Path);if err!=nil||!bytes.Equal(before,after){t.Fatal("journal changed",err)}
 if _,err=os.Lstat(g.Store.Path);!os.IsNotExist(err){t.Fatal("committed entry appeared",err)}
}

type initialNativeScopeChangingRunner struct{
 *capabilityNativeFake
 change func()error
}
func(f *initialNativeScopeChangingRunner)Run(ctx context.Context,n string,args ...string)(string,error){
 if f.change!=nil{change:=f.change;f.change=nil;if err:=change();err!=nil{return "",err}}
 return f.capabilityNativeFake.Run(ctx,n,args...)
}

func TestInitialNativeScopeRefusesConflictsAndDrift(t *testing.T){
 for _,name:=range []string{"boot","intent","base","neighbor","neighbor_scope","br0","lan","vpn6","legacy_hook","legacy_cron","legacy_filter","foreign_chain","dangling_jump","mark","rule4","rule6","kernel_drift","discovery_drift","clock","digest","state","null_state","symlink_state","state_drift","journal_drift","missing_journal","wrong_kind","canceled"}{
  t.Run(name,func(t *testing.T){
   j,g,p,f,files,c,d:=initialNativeScopeFixture(t)
   ctx,cancel:=context.WithCancel(context.Background());defer cancel()
   l,err:=runlock.Acquire(c.LockPath);if err!=nil{t.Fatal(err)};defer l.Release()
   switch name{
   case "boot":files.boot="aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
   case "intent":files.director=strings.Replace(files.director,"one","edited",1)
   case "base":f.raw[0]=strings.Replace(f.raw[0],"10001: from 192.0.2.10 lookup wgc1","10001: from 192.0.2.10 lookup wgc2",1)
   case "neighbor":f.values["ip -6 neigh show dev br0"]="2001:db8:1::10 lladdr 02:00:00:00:00:10 DELAY"
   case "neighbor_scope":f.values["ip -6 neigh show dev br0"]=strings.Replace(f.values["ip -6 neigh show dev br0"],"2001:db8:1::11","2001:db8:2::11",1)
   case "br0":f.values["ip link show"]="1: lo: <UP>\n3: ppp0: <UP>\n4: wgc1: <UP>\n5: wgc2: <UP>"
   case "lan":f.values["ip -6 route show table main"]="2001:db8:2::/64 dev br0 proto kernel"
   case "vpn6":f.values["ip -6 route show table wgc1"]="2000::/4 dev wgc1"
   case "legacy_hook":files.hook="mwg6"
   case "legacy_cron":f.values["cru l"]="avpctl"
   case "legacy_filter":f.raw[2]+="-N mwg6\n"
   case "foreign_chain":f.raw[3]+="-N NX6FA\n"
   case "dangling_jump":f.raw[4]+="-A PREROUTING -j NX6MA\n"
   case "mark":f.raw[4]+="-A PREROUTING -j MARK --set-xmark 0x10000/0xf0000\n"
   case "rule4":f.raw[0]+="9000: from 192.0.2.10 lookup wgc2\n"
   case "rule6":f.raw[1]+="12101: from all fwmark 0x10000/0xf0000 lookup wgc1\n"
   case "kernel_drift":f.capabilityKernelFake.drift=true
   case "discovery_drift":f.drift=true
   case "clock":g.Clock=func()time.Time{return time.Unix(199,0)}
   case "digest":d="wrong"
   case "state":if err=os.WriteFile(g.Store.Path,j.After,0600);err!=nil{t.Fatal(err)}
   case "null_state":if err=os.WriteFile(g.Store.Path,[]byte("null"),0600);err!=nil{t.Fatal(err)}
   case "symlink_state":if err=os.Symlink(filepath.Join(filepath.Dir(g.Store.Path),"missing"),g.Store.Path);err!=nil{t.Fatal(err)}
   case "state_drift":g.Runner=&initialNativeScopeChangingRunner{f,func()error{return os.WriteFile(g.Store.Path,j.After,0600)}}
   case "journal_drift":g.Runner=&initialNativeScopeChangingRunner{f,func()error{j.UpdatedUnix++;raw,e:=control.EncodeCapabilityJournal(j);if e!=nil{return e};return os.WriteFile(c.Journal.Path,raw,0600)}}
   case "missing_journal":if err=os.Remove(c.Journal.Path);err!=nil{t.Fatal(err)}
   case "wrong_kind":other:=capabilityJournalFixture(t);raw,e:=control.EncodeCapabilityJournal(other);if e!=nil{t.Fatal(e)};if err=os.WriteFile(c.Journal.Path,raw,0600);err!=nil{t.Fatal(err)};d,e=control.CapabilityJournalFingerprint(other);if e!=nil{t.Fatal(e)}
   case "canceled":cancel()
   }
   got,err:=g.inspectInitialCapabilityPreparationLocked(ctx,c,p,d)
   if err==nil||!reflect.DeepEqual(got,capabilityNativeScope{}){t.Fatal("invalid initial observation accepted",got,err)}
  })
 }
}
