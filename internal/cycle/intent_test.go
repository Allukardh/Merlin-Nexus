package cycle

import(
 "reflect"
 "strings"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/decision"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/health"
 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
 "github.com/Allukardh/Merlin-Nexus/internal/routeverify"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)
func intentFixture(t *testing.T)(config.AdaptiveProfile,runtime.Record){
 t.Helper()
 p,_:=config.Adaptive("balanced")
 lan:=firewall.LAN{Interface:"br0",Local4:[]string{"192.0.2.0/24"}}
 s,c:=sample(1000);q,e:=Prepare(p,integrationBoot,nil,s,c,lan,1000)
 if e!=nil||q.After==nil{t.Fatalf("%+v %v",q,e)}
 s,c=sample(1300);q,e=Prepare(p,integrationBoot,q.After,s,c,lan,1300)
 if e!=nil||q.After==nil{t.Fatalf("%+v %v",q,e)}
 s,c=sample(1600);q,e=Prepare(p,integrationBoot,q.After,s,c,lan,1600)
 if e!=nil||q.Action!="switch"||q.After==nil{t.Fatalf("%+v %v",q,e)}
 return p,*q.After
}
func changedIntent(hosts []inventory.Host)(health.Sample,discovery.Snapshot){
 s,c:=sample(1900)
 c.IntentFingerprint=strings.Repeat("b",64);c.Inventory.Hosts=hosts
 s.Snapshot.IntentFingerprint=c.IntentFingerprint;s.Snapshot.Inventory.Hosts=hosts;s.Result.IntentFingerprint=c.IntentFingerprint
 return s,c
}
func TestIntentAdditionKeepsExistingAdaptiveDestination(t *testing.T){
 p,prior:=intentFixture(t)
 st:=prior.Decisions["192.0.2.10"];st.PendingVPN="wgc3";st.PendingRuns=1;prior.Decisions["192.0.2.10"]=st
 hosts:=[]inventory.Host{{IPv4:"192.0.2.10",MAC:"02:00:00:00:00:10",Interface:"wgc1"},{IPv4:"192.0.2.11",MAC:"02:00:00:00:00:11",Interface:"wgc1"}}
 s,c:=changedIntent(hosts)
 c.Neighbors=append(c.Neighbors,routeverify.Neighbor{Address:"2001:db8::11",MAC:hosts[1].MAC,State:"STALE"})
 q,e:=PrepareIntent(p,integrationBoot,prior,s,c,prior.LAN,1900)
 if e!=nil||q.Action!="reconcile_policy"||q.After==nil{t.Fatalf("%+v %v",q,e)}
 if len(q.Changes)!=1||q.Changes[0].Kind!="added"||q.After.Kernel.Assignments[0].Destination!="wgc2"||q.After.Kernel.Assignments[1].Destination!="wgc1"||!reflect.DeepEqual(st,q.After.Decisions[hosts[0].IPv4]){t.Fatalf("%+v",q)}
 fw,e:=firewall.Build(prior.Projection,q.After.Projection,prior.LAN,q.After.Kernel.Slot)
 if e!=nil||!reflect.DeepEqual(fw.AffectedMACs,[]string{hosts[1].MAC}){t.Fatalf("%+v %v",fw,e)}
}
func TestIntentProfileChangeResetsCountersButNotDestination(t *testing.T){
 p,prior:=intentFixture(t)
 st:=prior.Decisions["192.0.2.10"];st.PendingVPN="wgc3";st.PendingRuns=2;prior.Decisions["192.0.2.10"]=st
 p.SwitchStableRuns++
 s,c:=sample(1900)
 q,e:=PrepareIntent(p,integrationBoot,prior,s,c,prior.LAN,1900)
 if e!=nil||q.Action!="metadata_only"||q.After==nil||!q.ProfileChanged||!reflect.DeepEqual(q.After.Kernel,prior.Kernel){t.Fatalf("%+v %v",q,e)}
 got:=q.After.Decisions["192.0.2.10"]
 if got.PendingRuns!=0||got.LastSwitchUnix!=st.LastSwitchUnix{t.Fatalf("%+v",got)}
 if prior.Decisions["192.0.2.10"].PendingRuns!=2{t.Fatal("mutated prior")}
 if _,e=Prepare(p,integrationBoot,&prior,s,c,prior.LAN,1900);e==nil{t.Fatal("same-name changed profile accepted by adaptive cycle")}
}
func TestIntentPreferenceEqualsEffectiveNeedsOverlayChange(t *testing.T){
 p,prior:=intentFixture(t)
 s,c:=changedIntent([]inventory.Host{{IPv4:"192.0.2.10",MAC:"02:00:00:00:00:10",Interface:"wgc2"}})
 q,e:=PrepareIntent(p,integrationBoot,prior,s,c,prior.LAN,1900)
 if e!=nil||q.Action!="reconcile_policy"||q.After==nil||len(q.After.Projection.IPv4Overrides)!=0||q.After.Preferred["192.0.2.10"]!="wgc2"||!reflect.DeepEqual(q.After.Kernel.Assignments,prior.Kernel.Assignments){t.Fatalf("%+v %v",q,e)}
 fw,e:=firewall.Build(prior.Projection,q.After.Projection,prior.LAN,q.After.Kernel.Slot)
 if e!=nil||len(fw.AffectedMACs)!=1||fw.AffectedMACs[0]!="02:00:00:00:00:10"{t.Fatalf("overlay scope %+v %v",fw,e)}
}
func TestIntentRemovalReturnsNativeAndRebindingBlocks(t *testing.T){
 p,prior:=intentFixture(t)
 s,c:=changedIntent(nil)
 q,e:=PrepareIntent(p,integrationBoot,prior,s,c,prior.LAN,1900)
 if e!=nil||q.After==nil||q.Action!="reconcile_policy"||len(q.After.Kernel.Assignments)!=0||q.Changes[0].Kind!="removed_to_native"||q.Changes[0].NewDestination!=""{t.Fatalf("%+v %v",q,e)}
 for _,h:=range []inventory.Host{{IPv4:"192.0.2.10",MAC:"02:00:00:00:00:99",Interface:"wgc1"},{IPv4:"192.0.2.99",MAC:"02:00:00:00:00:10",Interface:"wgc1"}}{
  s,c=changedIntent([]inventory.Host{h});q,e=PrepareIntent(p,integrationBoot,prior,s,c,prior.LAN,1900)
  if e!=nil||q.After!=nil||len(q.Blockers)==0{t.Fatalf("%+v %v",q,e)}
 }
 s,c=changedIntent([]inventory.Host{{IPv4:"192.0.2.11",MAC:"02:00:00:00:00:11",Interface:"wgc1"}})
 q,e=PrepareIntent(p,integrationBoot,prior,s,c,prior.LAN,1900)
 if e!=nil||q.After!=nil||len(q.Blockers)==0{t.Fatalf("unobserved addition %+v %v",q,e)}
 s,c=sample(1900);s.Result.Measurements[1].IPv6.Health=decision.Unknown
 // explicitly request a different verified base; unknown cannot be proposed.
 prior.Preferred["192.0.2.10"]="wgc1"
 prior.Decisions["192.0.2.10"]=decision.AdaptiveState{}
 lan:=prior.LAN;lan.Local4=[]string{"192.0.3.0/24"}
 q,e=PrepareIntent(p,integrationBoot,prior,s,c,lan,1900)
 if e!=nil||q.After!=nil||len(q.Blockers)==0{t.Fatalf("LAN drift %+v %v",q,e)}
}
