package runtime

import(
 "errors"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "github.com/Allukardh/Merlin-Nexus/internal/decision"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
 "github.com/Allukardh/Merlin-Nexus/internal/ipv6"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelbackend"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
)
const boot="12345678-1234-1234-1234-123456789abc"
const other="abcdef12-1234-1234-1234-123456789abc"
func record(t *testing.T)Record{
 t.Helper()
 targets,e:=ipv6.BuildEffectiveTargets([]inventory.Host{{IPv4:"192.0.2.10",MAC:"02:00:00:00:00:10",Interface:"wan"}},"ppp0");if e!=nil{t.Fatal(e)}
 p:=routing.KernelProjection{IPv4Overrides:map[string]string{"192.0.2.10":"main"},IPv4ExpectedEgress:map[string]string{"192.0.2.10":"ppp0"},IPv6Targets:targets}
 l,e:=kernelrules.Build(p,kernelrules.Ledger{});if e!=nil{t.Fatal(e)}
 lan:=firewall.LAN{Interface:"br0",Local4:[]string{"192.0.2.0/24"}}
 fw,e:=firewall.Build(p,p,lan,"A");if e!=nil{t.Fatal(e)}
 return Record{Schema:Schema,BootID:boot,IntentFingerprint:strings.Repeat("a",64),CommittedUnix:100,LastSampleUnix:90,Profile:"balanced",
 Kernel:kernelbackend.State{Slot:"A",Ledger:l,Assignments:[]routing.Assignment{{IP:targets[0].IPv4,MAC:targets[0].MAC,Destination:"wan"}},Chains:fw.Final},Projection:p,LAN:lan,Decisions:map[string]decision.AdaptiveState{"192.0.2.10":{}}}
}
func TestRoundTripAndBootMismatch(t *testing.T){
 s:=Store{Path:filepath.Join(t.TempDir(),"private","committed.json")}
 r:=record(t)
 if e:=s.Save(r,boot);e!=nil{t.Fatal(e)}
 x,e:=s.Load(boot);if e!=nil||x==nil||x.Kernel.Slot!="A"{t.Fatalf("%+v %v",x,e)}
 if _,e=s.Load(other);!errors.Is(e,ErrDifferentBoot){t.Fatal(e)}
 r.BootID=other
 if e=s.Save(r,other);!errors.Is(e,ErrDifferentBoot){t.Fatal("overwrote stale evidence",e)}
}
func TestCorruptOrInconsistentStateRefused(t *testing.T){
 s:=Store{Path:filepath.Join(t.TempDir(),"private","committed.json")}
 r:=record(t);r.Kernel.Assignments[0].Destination="wgc1"
 if e:=s.Save(r,boot);e==nil{t.Fatal("accepted inconsistent assignment")}
 r=record(t);r.Kernel.Chains[0].Rules=nil
 if e:=s.Save(r,boot);e==nil{t.Fatal("accepted inconsistent chain")}
 r=record(t);if e:=s.Save(r,boot);e!=nil{t.Fatal(e)}
 if e:=os.WriteFile(s.Path,[]byte("{broken"),0600);e!=nil{t.Fatal(e)}
 if e:=s.Save(r,boot);e==nil{t.Fatal("overwrote corrupt evidence")}
}
