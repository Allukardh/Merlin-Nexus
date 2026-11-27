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
 return a.ReadOK&&b.ReadOK&&a.Coverage&&b.Coverage&&a.Interface!=""&&a.Interface==b.Interface&&reflect.DeepEqual(canonicalRoutes(a.Raw),canonicalRoutes(b.Raw))
}

// FreshRanking refuses stale/replayed samples and changed destination
// route evidence. Handshake is refreshed from the re-read snapshot.
// The caller may pass lastSample=0 on first use. Recheck in the same
// transaction must use the previously committed timestamp, not the new one.
func FreshRanking(p config.AdaptiveProfile,s Sample,current discovery.Snapshot,now,lastSample,maxAge int64,required []string)([]decision.Path,error){
 if err:=p.Validate();err!=nil{return nil,err}
 if maxAge<=0||maxAge>900||now<=0||lastSample<0||s.Result.StartedAt<=0||
 s.Result.StartedAt>s.Result.FinishedAt||s.Result.FinishedAt>now||
 now-s.Result.StartedAt>maxAge||s.Result.FinishedAt<=lastSample||
 s.Snapshot.ObservedAt<=0||s.Snapshot.ObservedAt>s.Result.StartedAt||s.Result.StartedAt-s.Snapshot.ObservedAt>60||
 current.ObservedAt<s.Result.FinishedAt||current.ObservedAt>now||now-current.ObservedAt>30{
  return nil,fmt.Errorf("stale, replayed or inconsistent measurement timestamps")
 }
 if !s.Snapshot.ObservationComplete||!current.ObservationComplete||
 s.Snapshot.IntentFingerprint==""||s.Snapshot.IntentFingerprint!=current.IntentFingerprint||
 s.Result.IntentFingerprint!=current.IntentFingerprint{return nil,fmt.Errorf("intent changed or discovery incomplete")}
 seen:=map[string]bool{}
 measurements:=append([]routing.Measurement(nil),s.Result.Measurements...)
 for i,m:=range measurements{
  if seen[m.Name]{return nil,fmt.Errorf("duplicate measured path %s",m.Name)}
  seen[m.Name]=true
  old4,old6,_,_:=pathRoutes(s.Snapshot,m.Name)
  new4,new6,hs,ok:=pathRoutes(current,m.Name)
  if !sameRoute(old4,new4)||!sameRoute(old6,new6)||!ok{
   // Changed/missing route cannot be promoted to a confirmed outage
   // on this evidence alone.
   measurements[i].IPv4.Health=decision.Unknown
   measurements[i].IPv6.Health=decision.Unknown
   continue
  }
  if m.Name!="wan"{
   if hs<=0||hs>now{
    measurements[i].HandshakeAgeSec=nil
   }else{
    age:=now-hs
    measurements[i].HandshakeAgeSec=&age
   }
  }
 }
 plan,err:=routing.Build(p,routing.Input{NowUnix:now,Paths:measurements})
 if err!=nil{return nil,err}
 byName:=map[string]decision.Path{}
 for _,v:=range plan.Ranking{byName[v.Name]=v}
 for _,name:=range required{
  v,ok:=byName[name]
  if !ok||v.Health!=decision.Up||math.IsNaN(v.Score)||math.IsInf(v.Score,0){return nil,fmt.Errorf("destination %s is not freshly verified",name)}
 }
 return plan.Ranking,nil
}
