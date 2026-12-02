package cycle

import (
 "context"
 "crypto/sha256"
 "encoding/json"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/doctor"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/routeverify"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

const initialNativeReturnSide = "initial_native_return"

type initialGuardedReturnObservation struct{
 JournalFingerprint, ZeroFingerprint string
 ObservedUnix int64
 Guard4,Guard6 runtime.CapabilityGuardState
 Routes routeverify.RetirementResult
 captureDigest [32]byte
}

// inspectInitialGuardedReturnLocked is advisory only, before application
// or after complete confirmed reversal. Caller holds the existing lock.
// Returning to native WAN is a different intent, never inferred from
// the absence of an active Nexus policy or a failed VPN measurement.
// The trusted independent reader must establish current whole-scope native
// return safety, including firewall interaction, for the new zero intent.
// It must read bounded evidence, not transmit probes under this lock.
// There is no native independent producer or release authority here.
func(g MetadataGate)inspectInitialGuardedReturnLocked(ctx context.Context,c control.Controller,p config.AdaptiveProfile,expected,zeroIntent,target4,target6 string,independent CapabilityIndependentReader,maxAge int64)(initialGuardedReturnObservation,error){
 return g.inspectInitialGuardedReturnStepLocked(ctx,c,p,expected,zeroIntent,target4,target6,independent,maxAge,"")
}

func(g MetadataGate)inspectInitialGuardedReturnStepLocked(ctx context.Context,c control.Controller,p config.AdaptiveProfile,expected,zeroIntent,target4,target6 string,independent CapabilityIndependentReader,maxAge int64,inFlight string)(initialGuardedReturnObservation,error){
 var zero initialGuardedReturnObservation
 if ctx==nil||g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||independent==nil||maxAge<=0||maxAge>900||zeroIntent==""{
  return zero,fmt.Errorf("explicit guarded return scope and independent evidence required")
 }
 j,err:=g.readInitialStageJournalLocked(ctx,c,expected);if err!=nil{return zero,err}
 if err=validateInitialCapabilityStages(j);err!=nil{return zero,err}
 if (j.Phase!="capability_initial_guard"&&j.Phase!="capability_initial_rollback"&&j.Phase!="capability_initial_return"&&j.Phase!="capability_initial_return_cleanup")||len(j.Guards)==0{return zero,fmt.Errorf("guarded initial return requires confirmed guards")}
 if j.Phase=="capability_initial_rollback"{
  shape,err:=initialRollbackExpected(j);if err!=nil{return zero,err}
  if shape.attachments!=0||shape.rules!=0||shape.pending.Kind!=""{return zero,fmt.Errorf("initial rollback incomplete")}
 }
 if j.Phase!="capability_initial_guard"&&j.Phase!="capability_initial_rollback"&&j.NativeReturnIntent!=zeroIntent{return zero,fmt.Errorf("native return intent changed")}
 if len(j.Releases)>0&&j.Releases[len(j.Releases)-1].Status=="started"&&inFlight!=j.Releases[len(j.Releases)-1].Name{return zero,fmt.Errorf("interrupted release requires review")}
 for _,v:=range j.Guards{if v.Status!="attached"{return zero,fmt.Errorf("interrupted initial guard requires review")}}
 record,err:=runtime.DecodeCapabilityRecord(j.After);if err!=nil{return zero,err}
 fp,err:=p.Fingerprint()
 if err!=nil||fp!=record.ProfileFingerprint||p.Name!=record.Profile||zeroIntent==record.IntentFingerprint{
  return zero,fmt.Errorf("initial guarded return profile or changed zero intent invalid")
 }
 var hosts []routing.Assignment
 var devices []routeverify.NativeReturnDevice
 for _,d:=range record.Input.Devices{
  hosts=append(hosts,d.Assignment)
  devices=append(devices,routeverify.NativeReturnDevice{IP:d.IP,MAC:d.MAC})
 }
 start:=g.Clock().Unix()
 if start<j.UpdatedUnix{return zero,fmt.Errorf("guarded return predates journal")}
 last:=start
 stamp:=func()(int64,error){
  if err:=ctx.Err();err!=nil{return 0,err}
  now:=g.Clock().Unix()
  if now<last||now-start>maxAge{return 0,fmt.Errorf("guarded return clock or audit duration invalid")}
  last=now
  boot,err:=runtime.BootID(g.Files);if err!=nil{return 0,err}
  if boot!=j.Identity.BootID{return 0,runtime.ErrDifferentBoot}
  return now,nil
 }
 read:=func()(discovery.Snapshot,CapabilityKernelObservation,routeverify.RetirementResult,error){
  var s discovery.Snapshot
  var k CapabilityKernelObservation
  var routes routeverify.RetirementResult
  now,err:=stamp();if err!=nil{return s,k,routes,err}
  // Native return currently requires real dual-stack WAN. Unlike VPN
  // preparation, a missing WAN6 default cannot be accepted here.
  s=discovery.Read(ctx,g.Runner,g.Files,now)
  if err=nativeZeroScope(s,hosts,record.LAN,zeroIntent,j.UpdatedUnix,now,kernelrules.Ledger{});err!=nil{return s,k,routes,err}
  links:=map[string]bool{};for _,name:=range s.Links{links[name]=true}
  if !s.LinkInventoryRead||!links[record.LAN.Interface]||!links[s.WAN4.Interface]||!links[s.WAN6.Interface]{
   return s,k,routes,fmt.Errorf("native return links unavailable")
  }
  cron,err:=g.Runner.Run(ctx,"cru","l")
  if err!=nil||preflight.LegacyLines(cron)||len(doctor.LegacyHooks(g.Files,g.Hooks))!=0{return s,k,routes,fmt.Errorf("conflicting legacy native return scope")}
  if j.Phase=="capability_initial_rollback"{k,err=inspectInitialKernelWithRollback(ctx,g.Runner,j,"",false,true)}else{k,err=inspectInitialReturnKernel(ctx,g.Runner,j,inFlight)}
  if err!=nil{return s,k,routes,err}
  if len(k.Ledger.IPv4)!=0||len(k.Ledger.IPv6)!=0||len(k.Active.IPv4)!=0||len(k.Active.IPv6)!=0||len(k.Active.Mark6)!=0{return s,k,routes,fmt.Errorf("native return has residual application effects")}
  routes,err=routeverify.VerifyNativeMainAll(ctx,g.Runner,record.LAN.Interface,target4,target6,s.WAN4.Interface,s.WAN6.Interface,devices,s.Neighbors)
  if err!=nil||!routes.Complete{return s,k,routes,fmt.Errorf("native return route proof incomplete: %v",err)}
  return s,k,routes,nil
 }
 first,k,routes,err:=read();if err!=nil{return zero,err}
 v,err:=independent(ctx,expected,initialNativeReturnSide);if err!=nil{return zero,err}
 if v.JournalFingerprint!=expected||v.ActiveSide!=initialNativeReturnSide||v.BootID!=j.Identity.BootID||
  v.IntentFingerprint!=zeroIntent||v.ProfileFingerprint!=fp||!v.ScopeComplete||!v.PathSafe{
  return zero,fmt.Errorf("independent native return evidence absent, unsafe or mismatched")
 }
 // There is no proposed contained family on native return. PathSafe must
 // cover both families for every affected identity; ContainmentSafe cannot
 // substitute for a missing or unsafe native IPv6 path.
 next,k2,routes2,err:=read();if err!=nil{return zero,err}
 if next.ObservedAt<first.ObservedAt{return zero,fmt.Errorf("native return observation regressed")}
 first.ObservedAt=next.ObservedAt
 if !reflect.DeepEqual(first,next)||!reflect.DeepEqual(k,k2)||!reflect.DeepEqual(routes,routes2){
  return zero,fmt.Errorf("guarded native return evidence changed")
 }
 again,err:=g.readInitialStageJournalLocked(ctx,c,expected)
 if err!=nil||!reflect.DeepEqual(j,again){return zero,fmt.Errorf("guarded return journal or absent state changed: %v",err)}
 now,err:=stamp();if err!=nil{return zero,err}
 if v.ObservedUnix<j.UpdatedUnix||v.ObservedUnix>now||now-v.ObservedUnix>maxAge{return zero,fmt.Errorf("independent native return evidence expired or inconsistent")}
 next.ObservedAt=0
 raw,err:=json.Marshal(next);if err!=nil{return zero,err}
 h:=sha256.New();h.Write(raw);h.Write(k.captureDigest[:])
 var digest [32]byte;copy(digest[:],h.Sum(nil))
 return initialGuardedReturnObservation{JournalFingerprint:expected,ZeroFingerprint:zeroIntent,ObservedUnix:v.ObservedUnix,Guard4:k.Guard4,Guard6:k.Guard6,Routes:routes,captureDigest:digest},nil
}
