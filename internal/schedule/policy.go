// Package schedule contains a pure, bounded event and cadence policy.
// It does not install hooks, spawn processes, sleep, probe or write files.
package schedule

import(
 "fmt"
 "math"
 "strings"
)
type Reason uint8
const(
 Firewall Reason=1<<iota
 Tunnel
 Director
 Startup
)
const allReasons=Firewall|Tunnel|Director|Startup

// ReasonFor recognizes only the intended native event families. Exact
// firmware hook argument capture still needs physical verification;
// unrecognized service-event-end arguments never trigger a cycle.
func ReasonFor(hook,action,service string)Reason{
 switch hook{
 case "firewall-start":return Firewall
 case "wgclient-start","wgclient-stop":return Tunnel
 case "services-start":return Startup
 case "service-event-end":
  if action!="start"&&action!="stop"&&action!="restart"{return 0}
  if service=="vpndirector"||service=="vpnrouting0"{return Director}
  if len(service)==len("vpnrouting1")&&strings.HasPrefix(service,"vpnrouting")&&service[len(service)-1]>='1'&&service[len(service)-1]<='5'{return Director}
  if len(service)==4&&strings.HasPrefix(service,"wgc")&&service[3]>='1'&&service[3]<='5'{return Tunnel}
 }
 return 0
}
type Policy struct{
 ReconcileSec int64
 ProbeSec int64
 QuietSec int64
 MaxEventDelaySec int64
}
func DefaultPolicy()Policy{return Policy{ReconcileSec:60,ProbeSec:300,QuietSec:2,MaxEventDelaySec:15}}
func(p Policy)Validate()error{
 if p.ReconcileSec<=0||p.ReconcileSec>3600||p.ProbeSec<p.ReconcileSec||p.ProbeSec>86400||p.QuietSec<0||p.MaxEventDelaySec<p.QuietSec||p.MaxEventDelaySec>p.ReconcileSec{return fmt.Errorf("invalid scheduler cadence")}
 return nil
}
// Pending retains the generation after acknowledgement. A new event
// invalidates a prior acknowledgement even if it has the same reason.
type Pending struct{
 Generation uint64 `json:"generation"`
 Reasons Reason `json:"reasons"`
 FirstUnix int64 `json:"first_unix"`
 LastUnix int64 `json:"last_unix"`
}
func(p Pending)validate(now int64)error{
 if now<=0||p.Reasons & ^allReasons!=0{return fmt.Errorf("invalid event clock or reasons")}
 if p.Reasons==0{
  if p.FirstUnix!=0||p.LastUnix!=0{return fmt.Errorf("empty event batch has timestamps")}
 }else if p.Generation==0||p.FirstUnix<=0||p.FirstUnix>p.LastUnix||p.LastUnix>now{return fmt.Errorf("invalid event batch")}
 return nil
}
func Merge(p Pending,r Reason,now int64)(Pending,error){
 if e:=p.validate(now);e!=nil{return p,e}
 if r==0{return p,nil}
 if r & ^allReasons!=0||p.Generation==math.MaxUint64{return p,fmt.Errorf("invalid event reason or generation overflow")}
 if p.Reasons==0{p.FirstUnix=now}
 p.Generation++;p.Reasons|=r;p.LastUnix=now
 return p,nil
}
// Acknowledge clears only the exact observed generation; if an event
// arrived during work, preserve the whole batch for an extra pass.
func Acknowledge(p Pending,observed uint64,now int64)(Pending,error){
 if e:=p.validate(now);e!=nil{return p,e}
 if observed==0||observed>p.Generation{return p,fmt.Errorf("invalid acknowledgement generation")}
 if observed!=p.Generation{return p,nil}
 return Pending{Generation:p.Generation},nil
}
type Due struct{
 Reconcile bool `json:"reconcile"`
 Probe bool `json:"probe"`
 Recovery bool `json:"recovery"`
 EventGeneration uint64 `json:"event_generation,omitempty"`
 EventReasons Reason `json:"event_reasons,omitempty"`
}
// Evaluate only describes when work may be considered. The lifecycle
// classifier still determines whether a probe or repair is appropriate.
// Recovery wins over regular cadence; no event is acknowledged by this
// function. No sleeping under a control lock.
func Evaluate(p Policy,events Pending,now,lastReconcile,lastProbe int64,recoveryPending bool)(Due,error){
 var d Due
 if e:=p.Validate();e!=nil{return d,e}
 if e:=events.validate(now);e!=nil{return d,e}
 if lastReconcile<0||lastProbe<0||lastReconcile>now||lastProbe>now{return d,fmt.Errorf("invalid cadence timestamps")}
 if recoveryPending{d.Recovery=true;return d,nil}
 dueEvent:=events.Reasons!=0&&(now-events.LastUnix>=p.QuietSec||now-events.FirstUnix>=p.MaxEventDelaySec)
 d.Reconcile=lastReconcile==0||now-lastReconcile>=p.ReconcileSec||dueEvent
 d.Probe=lastProbe==0||now-lastProbe>=p.ProbeSec
 if d.Probe{d.Reconcile=true}
 if dueEvent{d.EventGeneration=events.Generation;d.EventReasons=events.Reasons}
 return d,nil
}
