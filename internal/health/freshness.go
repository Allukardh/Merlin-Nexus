package health

import (
 "fmt"
 "math"
 "reflect"
 "sort"
 "strings"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/decision"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
)

// Sample ties diagnostics to the discovery used for their collection.
// It is volatile and local; no external JSON is trusted as live evidence.
type Sample struct {
 Snapshot discovery.Snapshot
 Result Result
}
const DefaultMaxAgeSec int64 = 300

func pathRoutes(s discovery.Snapshot,name string)(discovery.Routes,discovery.Routes,int64,bool){
 if name=="wan"{return s.WAN4,s.WAN6,0,true}
 for _,t:=range s.Tunnels{if t.Name==name{return t.IPv4,t.IPv6,t.HandshakeUnix,t.HandshakeRead}}
 return discovery.Routes{},discovery.Routes{},0,false
}
func canonicalRoutes(s string)[]string{
 var lines []string
 for _,line:=range strings.Split(s,"\n"){if v:=strings.Join(strings.Fields(line)," ");v!=""{lines=append(lines,v)}}
 sort.Strings(lines)
 return lines
}
func sameRoute(a,b discovery.Routes)bool{
 return a.PolicyCoverage()&&b.PolicyCoverage()&&a.Coverage==b.Coverage&&a.PublicIPv6Coverage==b.PublicIPv6Coverage&&a.Interface!=""&&a.Interface==b.Interface&&reflect.DeepEqual(canonicalRoutes(a.Raw),canonicalRoutes(b.Raw))
}

// StructuralDown requires two successful WireGuard and independent kernel-link inventories separated by
// the sample window. Absence is only structural unavailability, not proof
// of provider outage. Failed inventory or a single disappearance is unknown.
func StructuralDown(old,current discovery.Snapshot,name string)bool{
 if len(name)!=4||!strings.HasPrefix(name,"wgc")||name[3]<'1'||name[3]>'5'||!old.ObservationComplete||!current.ObservationComplete||!old.WireGuardInventoryRead||!current.WireGuardInventoryRead||!old.LinkInventoryRead||!current.LinkInventoryRead||old.ObservedAt<=0||current.ObservedAt<=old.ObservedAt||old.IntentFingerprint==""||old.IntentFingerprint!=current.IntentFingerprint{return false}
 for _,s:=range []discovery.Snapshot{old,current}{for _,t:=range s.Tunnels{if t.Name==name{return false}};for _,link:=range s.Links{if link==name{return false}}}
 return true
}

// validateFreshSample binds a local measurement window to the current intent.
// Family-specific route and transport checks remain the caller's responsibility.
func validateFreshSample(p config.AdaptiveProfile,s Sample,current discovery.Snapshot,now,lastSample,maxAge int64)error{
 if err:=p.Validate();err!=nil{return err}
 if maxAge<=0||maxAge>900||now<=0||lastSample<0||s.Result.StartedAt<=0||
 s.Result.StartedAt>s.Result.FinishedAt||s.Result.FinishedAt>now||
 now-s.Result.StartedAt>maxAge||s.Result.FinishedAt<=lastSample||
 s.Snapshot.ObservedAt<=0||s.Snapshot.ObservedAt>s.Result.StartedAt||s.Result.StartedAt-s.Snapshot.ObservedAt>60||
 current.ObservedAt<s.Result.FinishedAt||current.ObservedAt>now||now-current.ObservedAt>30{
  return fmt.Errorf("stale, replayed or inconsistent measurement timestamps")
 }
 if !s.Snapshot.ObservationComplete||!current.ObservationComplete||
 s.Snapshot.IntentFingerprint==""||s.Snapshot.IntentFingerprint!=current.IntentFingerprint||
 s.Result.IntentFingerprint!=current.IntentFingerprint{return fmt.Errorf("intent changed or discovery incomplete")}
 return nil
}

// FreshRanking refuses stale/replayed samples and changed destination
// route evidence. Handshake is refreshed from the re-read snapshot.
// The caller may pass lastSample=0 on first use. Recheck in the same
// transaction must use the previously committed timestamp, not the new one.
func FreshRanking(p config.AdaptiveProfile,s Sample,current discovery.Snapshot,now,lastSample,maxAge int64,required []string)([]decision.Path,error){
 return freshRanking(p,s,current,now,lastSample,maxAge,required,nil)
}

// FreshCapabilityRanking preserves the strict legacy VPN ranking. Only the
// WAN row can use an already correlated capability assessment, and only
// metrics from covered, unchanged families. No new probes are sent.
func FreshCapabilityRanking(p config.AdaptiveProfile,s Sample,current discovery.Snapshot,now,lastSample,maxAge int64,wan decision.WANAssessment)([]decision.Path,error){
 return freshRanking(p,s,current,now,lastSample,maxAge,nil,&wan)
}

func freshRanking(p config.AdaptiveProfile,s Sample,current discovery.Snapshot,now,lastSample,maxAge int64,required []string,wan *decision.WANAssessment)([]decision.Path,error){
 if err:=validateFreshSample(p,s,current,now,lastSample,maxAge);err!=nil{return nil,err}
 seen:=map[string]bool{}
 measurements:=append([]routing.Measurement(nil),s.Result.Measurements...)
 for i,m:=range measurements{
  if seen[m.Name]{return nil,fmt.Errorf("duplicate measured path %s",m.Name)}
  seen[m.Name]=true
  // Diagnostic ICMP results cannot independently establish hard outage.
  if measurements[i].IPv4.Health==decision.Down{measurements[i].IPv4.Health=decision.Unknown}
  if measurements[i].IPv6.Health==decision.Down{measurements[i].IPv6.Health=decision.Unknown}
  if StructuralDown(s.Snapshot,current,m.Name){measurements[i].IPv4=routing.Family{Health:decision.Down};measurements[i].IPv6=routing.Family{Health:decision.Down};continue}
  old4,old6,_,_:=pathRoutes(s.Snapshot,m.Name)
  new4,new6,hs,ok:=pathRoutes(current,m.Name)
  if wan!=nil&&m.Name=="wan"{
   if !sameRoute(old4,new4){measurements[i].IPv4=routing.Family{Health:decision.Unknown}}
   if !sameRoute(old6,new6){measurements[i].IPv6=routing.Family{Health:decision.Unknown}}
   // A changed family cannot be made available by a caller-supplied
   // assessment. The scope-bound caller also checks window identity.
   if !sameRoute(old4,new4)||wan.Candidate==decision.WANDualCandidate&&!sameRoute(old6,new6){
    return nil,fmt.Errorf("WAN candidate route changed")
   }
   continue
  }
  if !sameRoute(old4,new4)||!sameRoute(old6,new6)||!ok{
   // Changed/missing route cannot be promoted to a confirmed outage
   // on this evidence alone.
   measurements[i].IPv4.Health=decision.Unknown
   measurements[i].IPv6.Health=decision.Unknown
   continue
  }
  if measurements[i].IPv4.Health==decision.Unknown&&corroboratedLoss(p,s,current,m.Name,true){measurements[i].IPv4.Health=decision.Down}
  if measurements[i].IPv6.Health==decision.Unknown&&corroboratedLoss(p,s,current,m.Name,false){measurements[i].IPv6.Health=decision.Down}
  if m.Name!="wan"{
   if hs<=0||hs>now{
    measurements[i].HandshakeAgeSec=nil
   }else{
    age:=now-hs
    measurements[i].HandshakeAgeSec=&age
   }
  }
 }
 for n:=1;n<=5;n++{name:=fmt.Sprintf("wgc%d",n);if !seen[name]&&StructuralDown(s.Snapshot,current,name){measurements=append(measurements,routing.Measurement{Name:name,IPv4:routing.Family{Health:decision.Down},IPv6:routing.Family{Health:decision.Down}})}}
 var ranking []decision.Path
 var err error
 if wan!=nil{ranking,err=routing.BuildCapabilityRanking(p,now,measurements,*wan)}else{
  var plan routing.Plan
  plan,err=routing.Build(p,routing.Input{NowUnix:now,Paths:measurements})
  ranking=plan.Ranking
 }
 if err!=nil{return nil,err}
 byName:=map[string]decision.Path{}
 for _,v:=range ranking{byName[v.Name]=v}
 for _,name:=range required{
  v,ok:=byName[name]
  if !ok||v.Health!=decision.Up||math.IsNaN(v.Score)||math.IsInf(v.Score,0){return nil,fmt.Errorf("destination %s is not freshly verified",name)}
 }
 return ranking,nil
}
