package cycle

import (
 "reflect"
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

func initialPlanFixture() (health.Sample,discovery.Snapshot) {
 s,c:=sample(1000)
 c.Inventory.IntentStatus=inventory.IntentSelected
 c.Inventory.Hosts=append([]inventory.Host(nil),c.Inventory.Hosts...)
 c.Inventory.Hosts=append(c.Inventory.Hosts,inventory.Host{IPv4:"192.0.2.11",MAC:"02:00:00:00:00:11",Interface:"wgc1"})
 c.Neighbors=append(c.Neighbors,routeverify.Neighbor{Address:"2001:db8::11",MAC:"02:00:00:00:00:11",State:"DELAY"})
 c.WAN4.Raw+="\n192.0.2.0/24 dev br0 proto kernel"
 c.WAN6=discovery.Routes{ReadOK:true,Raw:"2001:db8::/64 dev br0 proto kernel"}
 c.Rules4="0: from all lookup local\n10001: from 192.0.2.10 lookup wgc1\n10002: from 192.0.2.11 lookup wgc1\n32766: from all lookup main\n32767: from all lookup default"
 c.Rules6="0: from all lookup local\n32766: from all lookup main"
 c.Links=[]string{"br0","ppp0","wgc1","wgc2"}
 c.LinkInventoryRead,c.WireGuardInventoryRead=true,true
 c.Tunnels=append([]discovery.Tunnel(nil),c.Tunnels...)
 c.Tunnels[0].IPv6=discovery.Routes{ReadOK:true,PublicIPv6Coverage:true,Interface:"wgc1",Raw:"2000::/4 dev wgc1\n3000::/4 dev wgc1"}
 s.Snapshot=c;s.Snapshot.ObservedAt=980
 return s,c
}

func TestCapabilityBootstrapPlanFullInventoryWithoutWAN6(t *testing.T) {
 p,err:=config.Adaptive("balanced");if err!=nil{t.Fatal(err)}
 s,c:=initialPlanFixture()
 got,plan,err:=prepareCapabilityBootstrap(p,integrationBoot,s,c,1000)
 if err!=nil{t.Fatal(err)}
 if len(got.Input.Devices)!=2||len(plan.AffectedMACs)!=2||got.Input.Devices[0].Destination!="wgc1"||got.Input.Devices[1].Destination!="wgc1"||got.Input.WAN6!=""||got.LastSampleUnix!=999||len(got.Ledger.IPv6)!=1{t.Fatal(got,plan)}
}

func TestCapabilityBootstrapPlanRefusesIncompleteEvidence(t *testing.T) {
 p,_:=config.Adaptive("balanced")
 for _,name:=range []string{"empty","stale","changed_intent","missing_neighbor","foreign_rule","missing_base","missing_link","unknown_base_health","missing_prefix","outside_lan","duplicate"} {
  t.Run(name,func(t *testing.T){
   s,c:=initialPlanFixture()
   switch name {
   case "empty":c.Inventory.Hosts=nil
   case "stale":c.ObservedAt=960
   case "changed_intent":c.IntentFingerprint="wrong"
   case "missing_neighbor":c.Neighbors=c.Neighbors[:1]
   case "foreign_rule":c.Rules6+="\n12101: from all fwmark 0x10000/0xf0000 lookup wgc1"
   case "missing_base":c.Rules4="0: from all lookup local\n32766: from all lookup main"
   case "missing_link":c.Links=[]string{"br0","ppp0"}
   case "unknown_base_health":s.Result.Measurements[1].IPv6.Health=decision.Unknown
   case "missing_prefix":c.WAN6.Raw=""
   case "outside_lan":c.Neighbors[1].Address="2001:db8:2::11"
   case "duplicate":c.Inventory.Hosts[1]=c.Inventory.Hosts[0]
   }
   got,plan,err:=prepareCapabilityBootstrap(p,integrationBoot,s,c,1000)
   if err==nil||!reflect.DeepEqual(got,runtime.CapabilityRecord{})||!reflect.DeepEqual(plan,firewall.Plan{}){t.Fatal("invalid initial scope accepted",got,plan,err)}
  })
 }
}
