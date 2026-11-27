package routeverify

import(
 "context"
 "fmt"
 "reflect"
 "sort"

 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

type PartialRemovalResult struct{
 Removed RetirementResult `json:"removed"`
 Retained Result `json:"retained"`
 Complete bool `json:"complete"`
 ApplyEnabled bool `json:"apply_enabled"`
}

// VerifyPartialRemoval binds the removed and retained devices to one
// observed neighbor set. At cutover, removed native-dependent IPv4 is
// already main; an owned overlay still proves its old path. At the
// after boundary every removed device must use native main. Retained
// devices must keep their exact effective paths at both boundaries.
// Restored proof is separate and refuses any native-dependent removal.
func VerifyPartialRemoval(ctx context.Context,r systemio.Runner,lan firewall.LAN,target4,target6,wan4,wan6 string,removed []RetirementDevice,retained routing.KernelProjection,expected []Neighbor,before,restored bool)(out PartialRemovalResult,err error){
 if r==nil||len(removed)==0||len(retained.IPv6Targets)==0||restored&&!before{return out,fmt.Errorf("invalid partial removal proof scope")}
 if _,e:=firewall.Build(retained,retained,lan,"A");e!=nil{return out,e}
 macs,ips:=map[string]bool{},map[string]bool{}
 add:=func(ip,mac string)error{
  m,e:=normalizedMAC(mac);if e!=nil||ips[ip]||macs[m]{return fmt.Errorf("duplicate or invalid partial removal identity")}
  ips[ip],macs[m]=true,true;return nil
 }
 for _,d:=range removed{if e:=add(d.IP,d.MAC);e!=nil{return out,e};if restored&&!d.OwnedIPv4Overlay{return out,fmt.Errorf("removed native dependency cannot restore")}}
 for _,d:=range retained.IPv6Targets{if e:=add(d.IPv4,d.MAC);e!=nil{return out,e}}
 want,e:=retirementNeighbors(expected,macs);if e!=nil{return out,e}
 read:=func()error{
  if e:=ctx.Err();e!=nil{return e}
  raw,e:=r.Run(ctx,"ip","-6","neigh","show","dev",lan.Interface);if e!=nil{return e}
  ns,e:=Neighbors(raw,lan.Interface);if e!=nil{return e}
  got,e:=retirementNeighbors(ns,macs);if e!=nil{return e}
  if !reflect.DeepEqual(got,want){return fmt.Errorf("partial removal neighbor scope changed")}
  return nil
 }
 defer func(){if err!=nil{out.Complete=false;out.Removed.Complete=false;out.Retained.Complete=false}}()
 if e=read();e!=nil{return out,e}
 if restored{out.Removed,e=VerifyRestoredRetirement(ctx,r,lan.Interface,target4,target6,wan4,wan6,removed,expected)}else{
  out.Removed,e=VerifyRetirement(ctx,r,lan.Interface,target4,target6,wan4,wan6,removed,expected,before)
 }
 if e!=nil{return out,e}
 if e=read();e!=nil{return out,e}
 out.Retained,e=Verify(ctx,r,retained,lan.Interface,target4,target6);if e!=nil{return out,e}
 for _,v:=range out.Retained.Devices{
  var sources []string
  for _,x:=range v.IPv6{sources=append(sources,x.Source)}
  sort.Strings(sources)
  if !reflect.DeepEqual(sources,want[v.MAC]){return out,fmt.Errorf("retained route proof neighbor set changed")}
 }
 if e=read();e!=nil{return out,e}
 if e=ctx.Err();e!=nil{return out,e}
 out.Complete=out.Removed.Complete&&out.Retained.Complete&&len(out.Removed.Devices)==len(removed)&&len(out.Retained.Devices)==len(retained.IPv6Targets)
 return out,nil
}
