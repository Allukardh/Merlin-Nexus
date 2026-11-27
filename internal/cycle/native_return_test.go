package cycle

import(
 "testing"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/routeverify"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
)
func TestNativeReturnCandidate(t *testing.T){
 a:=routing.Assignment{IP:"192.0.2.10",MAC:"02:00:00:00:00:10",Destination:"wgc2"}
 ledger:=kernelrules.Ledger{IPv4:[]kernelrules.Rule{{Family:kernelrules.V4,Priority:9000,Source:a.IP,Table:"wgc2"}}}
 s:=discovery.Snapshot{ObservationComplete:true,IntentFingerprint:"fixture",Rules4:"0: from all lookup local\n9000: from 192.0.2.10 lookup wgc2\n32766: from all lookup main",Rules6:"0: from all lookup local\n32766: from all lookup main",NeighborsRead:true,Neighbors:[]routeverify.Neighbor{{Address:"2001:db8::10",MAC:a.MAC,State:"STALE"}},Inventory:inventory.Sources{Reservations:[]inventory.Reservation{{IPv4:a.IP,MAC:a.MAC}}}}
 if e:=nativeReturnCandidate(s,a,ledger);e!=nil{t.Fatal(e)}
 for _,tc:=range []struct{name string;change func(*discovery.Snapshot)}{
  {"missing reservation",func(s *discovery.Snapshot){s.Inventory.Reservations=nil}},
  {"rebound",func(s *discovery.Snapshot){s.Inventory.Reservations=[]inventory.Reservation{{IPv4:a.IP,MAC:"02:00:00:00:00:99"}}}},
  {"still selected",func(s *discovery.Snapshot){s.Inventory.Hosts=[]inventory.Host{{IPv4:a.IP,MAC:a.MAC,Interface:"wgc1"}}}},
  {"enabled WAN rule",func(s *discovery.Snapshot){s.Inventory.VPNRules=[]inventory.VPNRule{{Enabled:true,LocalIPv4:a.IP,Interface:"wan"}}}},
  {"stale native rule",func(s *discovery.Snapshot){s.Rules4+="\n11210: from 192.0.2.10 lookup wgc1"}},
  {"native prefix",func(s *discovery.Snapshot){s.Rules4+="\n11210: from 192.0.2.0/24 lookup wgc1"}},
  {"missing overlay",func(s *discovery.Snapshot){s.Rules4="32766: from all lookup main"}},
  {"negated selector",func(s *discovery.Snapshot){s.Rules4+="\n11210: not from 192.0.2.11 lookup wgc1"}},
  {"unknown IPv6 selector",func(s *discovery.Snapshot){s.Rules6+="\n1000: from all fwmark 0x1 lookup wgc1"}},
  {"offline",func(s *discovery.Snapshot){s.Neighbors=nil}},
 }{t.Run(tc.name,func(t *testing.T){v:=s;tc.change(&v);if e:=nativeReturnCandidate(v,a,ledger);e==nil{t.Fatal("ambiguous native return accepted")}})}
 if e:=nativeReturnCandidate(s,a,kernelrules.Ledger{});e==nil{t.Fatal("native-only prior accepted")}
}
