package health

import(
 "context"
 "fmt"
 "net/netip"
 "time"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/decision"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/probe"
 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)
type TCPObservation struct{
 Target string `json:"target"`
 RouteVerified bool `json:"route_verified"`
 Status probe.TCPStatus `json:"status"`
}
func tcpTargets(v4 bool)[]netip.AddrPort{
 if v4{return []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:443"),netip.MustParseAddrPort("8.8.8.8:443")}}
 return []netip.AddrPort{netip.MustParseAddrPort("[2606:4700:4700::1111]:443"),netip.MustParseAddrPort("[2001:4860:4860::8888]:443")}
}
func tcpFamily(ctx context.Context,r systemio.Runner,d probe.TCPDialer,f *FamilyEvidence,v4 bool){
 family:="-6";if v4{family="-4"}
 for _,target:=range tcpTargets(v4){
  ev:=TCPObservation{Target:target.String(),Status:probe.TCPUnknown}
  raw,e:=r.Run(ctx,"ip",family,"route","get",target.Addr().String(),"oif",f.Interface)
  if e==nil&&ctx.Err()==nil&&routeMatches(raw,f.Interface){
   ev.RouteVerified=true
   ev.Status=d.Connect(ctx,f.Interface,target,2*time.Second)
  }
  f.TCP=append(f.TCP,ev)
 }
}
// MeasureWithTCP is optional diagnostic corroboration. Probe only families
// where complete ICMP loss occurred and on paths with positive ICMP evidence
// for comparison. All sockets close immediately; no payload, DNS or writes.
func MeasureWithTCP(ctx context.Context,r systemio.Runner,d probe.TCPDialer,p config.AdaptiveProfile,s discovery.Snapshot,clock func()time.Time)(Result,error){
 return measureWithTCP(ctx,r,d,p,s,clock,false)
}

// MeasureWANFamilies extends the same diagnostic collection to include
// positive WAN TCP observations even when no ICMP loss triggered the
// comparator pass. It sends at most one TCP attempt per target/family/path
// in the existing collection. No independent egress or client proof,
// automatic fallback or policy write follows from this diagnostic result.
// Caller supplies a bounded context and an already observed snapshot.
func MeasureWANFamilies(ctx context.Context,r systemio.Runner,d probe.TCPDialer,p config.AdaptiveProfile,s discovery.Snapshot,clock func()time.Time)(Result,error){
 if ctx==nil||r==nil||d==nil||clock==nil{return Result{},fmt.Errorf("explicit WAN measurement adapters required")}
 if e:=ctx.Err();e!=nil{return Result{},e}
 return measureWithTCP(ctx,r,d,p,s,clock,true)
}

func measureWithTCP(ctx context.Context,r systemio.Runner,d probe.TCPDialer,p config.AdaptiveProfile,s discovery.Snapshot,clock func()time.Time,wanFamilies bool)(Result,error){
 out,e:=Measure(ctx,r,p,s,clock);if e!=nil||d==nil{return out,e}
 for _,v4:=range []bool{true,false}{
  needed:=false
  for _,v:=range out.Evidence{f:=v.IPv6;if v4{f=v.IPv4};needed=needed||f.AllICMPLost}
  if !needed&&!wanFamilies{continue}
  for i:=range out.Evidence{
   if e=ctx.Err();e!=nil{return out,e}
   f:=&out.Evidence[i].IPv6;if v4{f=&out.Evidence[i].IPv4}
   // Reuse the corroboration pass: no second TCP loop for WAN.
   // Missing route coverage stays unknown and sends no WAN probe.
   wan:=s.WAN6;if v4{wan=s.WAN4}
   explicitWAN:=wanFamilies&&out.Evidence[i].Name=="wan"&&wan.ReadOK&&wan.Coverage&&wan.Interface!=""&&f.Interface==wan.Interface
   if explicitWAN||needed&&(f.AllICMPLost||f.Metric.Health==decision.Up){tcpFamily(ctx,r,d,f,v4)}
  }
 }
 if e=ctx.Err();e!=nil{return out,e}
 out.FinishedAt=clock().Unix()
 out.Note="preview only; optional bound TCP corroboration of ICMP loss; ranking requires fresh discovery recheck"
 if wanFamilies{out.Note="diagnostic only; WAN family TCP observations plus loss corroboration; no independent client or egress proof"}
 return out,nil
}
func completeTCP(f FamilyEvidence,v4 bool,want probe.TCPStatus)bool{
 targets:=tcpTargets(v4)
 if len(f.TCP)!=len(targets)||f.Interface==""{return false}
 for i,t:=range targets{v:=f.TCP[i];if v.Target!=t.String()||!v.RouteVerified||v.Status!=want{return false}}
 return true
}
func fullICMPLoss(f FamilyEvidence,targets []string)bool{
 if !f.AllICMPLost||len(targets)<2||len(f.Targets)!=len(targets){return false}
 for i,t:=range targets{v:=f.Targets[i];if v.Target!=t||!v.RouteVerified||v.Stats==nil||v.Stats.LossPercent!=100{return false}}
 return true
}
func evidenceFamily(p PathEvidence,v4 bool)FamilyEvidence{if v4{return p.IPv4};return p.IPv6}
func stableFamily(s Sample,current discovery.Snapshot,name string,v4 bool,iface string)bool{
 a,b,_,_:=pathRoutes(s.Snapshot,name)
 c,d,_,ok:=pathRoutes(current,name)
 if !ok{return false}
 if v4{return a.Interface==iface&&sameRoute(a,c)}
 return b.Interface==iface&&sameRoute(b,d)
}
// corroboratedLoss describes path-specific failure, not the provider's
// root cause. Two literal TCP endpoints time out after binding, ICMP has
// complete loss to at least two targets, and another freshly verified path
// reaches both TCP endpoints in the same family. No ICMP-only hard failure.
func corroboratedLoss(p config.AdaptiveProfile,s Sample,current discovery.Snapshot,name string,v4 bool)bool{
 var suspect *PathEvidence
 seen:=map[string]bool{}
 for i,v:=range s.Result.Evidence{
  if seen[v.Name]{return false};seen[v.Name]=true
  if v.Name==name{suspect=&s.Result.Evidence[i]}
 }
 if suspect==nil{return false}
 f:=evidenceFamily(*suspect,v4)
 targets:=p.TargetsIPv6;if v4{targets=p.Policy.Targets}
 if !fullICMPLoss(f,targets)||!completeTCP(f,v4,probe.TCPTimeout)||!stableFamily(s,current,name,v4,f.Interface){return false}
 for _,other:=range s.Result.Evidence{
  if other.Name==name{continue}
  q:=evidenceFamily(other,v4)
  if q.Interface==f.Interface||q.Metric.Health!=decision.Up||!completeTCP(q,v4,probe.TCPConnected)||!stableFamily(s,current,other.Name,v4,q.Interface){continue}
  return true
 }
 return false
}
