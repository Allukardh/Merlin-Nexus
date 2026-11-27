package routeverify

import (
 "context"
 "fmt"
 "net/netip"
 "reflect"
 "sort"
 "strings"

 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

type RetirementDevice struct {
 IP string
 MAC string
 PriorDestination string
 PriorIPv4Egress string
 PriorIPv6Egress string
 PriorMark int
 OwnedIPv4Overlay bool
}

type RetirementEvidence struct {
 IP string `json:"ipv4"`
 MAC string `json:"mac"`
 IPv4 Evidence `json:"ipv4_route"`
 PriorMarkedIPv6 []Evidence `json:"prior_marked_ipv6,omitempty"`
 NativeIPv6 []Evidence `json:"native_ipv6"`
 Complete bool `json:"complete"`
}

type RetirementResult struct {
 Devices []RetirementEvidence `json:"devices"`
 Complete bool `json:"complete"`
 ApplyEnabled bool `json:"apply_enabled"`
}

// retirementNeighbors compares usable address/MAC identity, not volatile
// NUD state. Unrelated neighbors do not belong to this transaction.
func retirementNeighbors(ns []Neighbor,macs map[string]bool)(map[string][]string,error){
 out:=map[string][]string{}
 seen:=map[string]string{}
 for _,n:=range ns{
  m,e:=normalizedMAC(n.MAC);a,ae:=netip.ParseAddr(n.Address)
  if e!=nil||ae!=nil||!global6.Contains(a)||a.Zone()!=""||a.String()!=n.Address{return nil,fmt.Errorf("invalid neighbor evidence")}
  switch n.State{case "REACHABLE","STALE","DELAY","PROBE","PERMANENT":default:return nil,fmt.Errorf("unusable neighbor evidence")}
  if old,ok:=seen[n.Address];ok{if old!=m{return nil,fmt.Errorf("conflicting retirement neighbor identity")};continue}
  seen[n.Address]=m
  if macs[m]{out[m]=append(out[m],n.Address)}
 }
 for m:=range macs{
  if len(out[m])==0{return nil,fmt.Errorf("no usable IPv6 neighbor for %s",m)}
  sort.Strings(out[m])
 }
 return out,nil
}

// VerifyRetirement simulates both families for every affected host. Before
// removal an owned overlay must still select its prior destination; native-
// dependent IPv4 must already use main. IPv6 is checked with prior mark
// and mark zero. After removal only native main is required. A fresh
// neighbor read on both sides must match the caller's observed scope.
// No packet probes, policy changes or inference of firewall acceptance.
func VerifyRetirement(ctx context.Context,r systemio.Runner,lan,target4,target6,wan4,wan6 string,devices []RetirementDevice,expected []Neighbor,before bool)(RetirementResult,error){
 return verifyRetirement(ctx,r,lan,target4,target6,wan4,wan6,devices,expected,before,false,false)
}

// VerifyRestoredRetirement independently proves the old effective policy
// after guarded rollback. No native-main mark-zero route is required:
// failed desired native forwarding must not prevent a proven restoration.
// Every host must have an independently owned IPv4 overlay.
func VerifyRestoredRetirement(ctx context.Context,r systemio.Runner,lan,target4,target6,wan4,wan6 string,devices []RetirementDevice,expected []Neighbor)(RetirementResult,error){
 return verifyRetirement(ctx,r,lan,target4,target6,wan4,wan6,devices,expected,true,true,false)
}
// NativeReturnDevice deliberately has no hypothetical prior destination.
type NativeReturnDevice struct{
 IP string
 MAC string
}

// VerifyNativeMainAll proves mark-zero main routes for the entire affected
// set, independently of an earlier selected VPN policy. It cannot prove
// firewall acceptance or permission to release guards.
func VerifyNativeMainAll(ctx context.Context,r systemio.Runner,lan,target4,target6,wan4,wan6 string,devices []NativeReturnDevice,expected []Neighbor)(RetirementResult,error){
 ds:=make([]RetirementDevice,0,len(devices))
 for _,v:=range devices{ds=append(ds,RetirementDevice{IP:v.IP,MAC:v.MAC})}
 return verifyRetirement(ctx,r,lan,target4,target6,wan4,wan6,ds,expected,false,false,true)
}
func verifyRetirement(ctx context.Context,r systemio.Runner,lan,target4,target6,wan4,wan6 string,devices []RetirementDevice,expected []Neighbor,before,restored,nativeOnly bool)(out RetirementResult,err error){
 if r==nil||!iface.MatchString(lan)||len(devices)==0{return out,fmt.Errorf("invalid retirement route scope")}
 a,e:=netip.ParseAddr(target4);z,ze:=netip.ParseAddr(target6)
 if e!=nil||ze!=nil||!a.Is4()||!a.IsGlobalUnicast()||a.IsPrivate()||!global6.Contains(z)||z.Zone()!=""{return out,fmt.Errorf("literal external retirement targets required")}
 for _,v:=range []string{wan4,wan6}{if !iface.MatchString(v)||v==lan||strings.HasPrefix(v,"wgc")||strings.HasPrefix(v,"tun"){return out,fmt.Errorf("invalid native retirement egress")}}
 macs,ips:=map[string]bool{},map[string]bool{}
 for _,d:=range devices{
  if restored&&!d.OwnedIPv4Overlay{return out,fmt.Errorf("native-dependent retirement cannot restore prior policy")}
  m,e:=normalizedMAC(d.MAC);ip,ie:=netip.ParseAddr(d.IP)
  if e!=nil||ie!=nil||!ip.Is4()||ip.String()!=d.IP||macs[m]||ips[d.IP]{return out,fmt.Errorf("invalid or duplicate retirement device")}
  macs[m],ips[d.IP]=true,true
  if nativeOnly{continue}
  n:=0
  if d.PriorDestination=="wan"{
   n=6
   // Historical WAN egress need not equal current WAN after removal.
   // Before removal a changed WAN egress must not be called proven.
   if !d.OwnedIPv4Overlay||!iface.MatchString(d.PriorIPv4Egress)||!iface.MatchString(d.PriorIPv6Egress)||d.PriorIPv4Egress==lan||d.PriorIPv6Egress==lan||strings.HasPrefix(d.PriorIPv4Egress,"wgc")||strings.HasPrefix(d.PriorIPv6Egress,"wgc")||strings.HasPrefix(d.PriorIPv4Egress,"tun")||strings.HasPrefix(d.PriorIPv6Egress,"tun")||before&&(d.PriorIPv4Egress!=wan4||d.PriorIPv6Egress!=wan6){return out,fmt.Errorf("invalid prior WAN scope")}
  }else if len(d.PriorDestination)==4&&strings.HasPrefix(d.PriorDestination,"wgc")&&d.PriorDestination[3]>='1'&&d.PriorDestination[3]<='5'{
   n=int(d.PriorDestination[3]-'0')
   if d.PriorIPv4Egress!=d.PriorDestination||d.PriorIPv6Egress!=d.PriorDestination{return out,fmt.Errorf("inconsistent prior VPN egress")}
  }
  if n==0||d.PriorMark!=n*0x10000{return out,fmt.Errorf("invalid prior destination or mark")}
 }
 wanted,e:=retirementNeighbors(expected,macs);if e!=nil{return out,e}
 read:=func()error{
  if e:=ctx.Err();e!=nil{return e}
  raw,e:=r.Run(ctx,"ip","-6","neigh","show","dev",lan);if e!=nil{return e}
  ns,e:=Neighbors(raw,lan);if e!=nil{return e}
  got,e:=retirementNeighbors(ns,macs);if e!=nil{return e}
  if !reflect.DeepEqual(got,wanted){return fmt.Errorf("retirement neighbor scope changed")}
  return nil
 }
 if e=read();e!=nil{return out,e}
 complete:=true
 for _,d:=range devices{
  if e=ctx.Err();e!=nil{return out,e}
  m,_:=normalizedMAC(d.MAC)
  v:=RetirementEvidence{IP:d.IP,MAC:m}
  dest,egress:="wan",wan4
  if before&&d.OwnedIPv4Overlay{dest,egress=d.PriorDestination,d.PriorIPv4Egress}
  v.IPv4=check(ctx,r,"-4",lan,d.IP,a.String(),egress,dest,0)
  v.Complete=v.IPv4.Verified
  for _,src:=range wanted[m]{
   if before{
    x:=check(ctx,r,"-6",lan,src,z.String(),d.PriorIPv6Egress,d.PriorDestination,d.PriorMark)
    v.PriorMarkedIPv6=append(v.PriorMarkedIPv6,x);v.Complete=v.Complete&&x.Verified
   }
   if !restored{
    x:=check(ctx,r,"-6",lan,src,z.String(),wan6,"wan",0)
    v.NativeIPv6=append(v.NativeIPv6,x);v.Complete=v.Complete&&x.Verified
   }
  }
  out.Devices=append(out.Devices,v);complete=complete&&v.Complete
 }
 if e=read();e!=nil{return out,e}
 if e=ctx.Err();e!=nil{return out,e}
 out.Complete=complete
 return out,nil
}
