package runtime

import (
 "reflect"
 "strings"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/decision"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
)

func initialCapabilityFixture() (routing.CapabilityInput, firewall.LAN) {
 return routing.CapabilityInput{Devices: []routing.CapabilityRequest{
  {Assignment: routing.Assignment{IP:"192.0.2.11", MAC:"02:00:00:00:00:11", Destination:"wgc1"}, Base:"wgc1", IPv6:routing.IPv6Forward},
  {Assignment: routing.Assignment{IP:"192.0.2.10", MAC:"02:00:00:00:00:10", Destination:"wgc1"}, Base:"wgc1", IPv6:routing.IPv6Forward},
 }}, firewall.LAN{Interface:"br0",Local4:[]string{"192.0.2.0/24"},Local6:[]string{"2001:db8:1::/64"}}
}

func TestInitialCapabilityCanonicalAndSuccessor(t *testing.T) {
 in, lan := initialCapabilityFixture()
 got, plan, err := PrepareInitialCapabilityRecord(boot,strings.Repeat("a",64),"balanced",strings.Repeat("b",64),in,lan,110,120)
 if err != nil { t.Fatal(err) }
 if got.Slot!="A" || got.Input.Devices[0].IP!="192.0.2.10" ||
  len(got.Ledger.IPv4)!=0 || len(got.Ledger.IPv6)!=1 || got.Ledger.IPv6[0].Mark!=0x10000 ||
  !reflect.DeepEqual(plan.Final,got.Chains) || len(plan.AffectedMACs)!=2 || len(plan.Temporary)!=2 {
  t.Fatal(got,plan)
 }
 for _, a := range in.Devices {
  if !reflect.DeepEqual(got.Decisions[a.IP],decision.AdaptiveState{}) { t.Fatal("nonzero initial history") }
  for _, c := range plan.Temporary {
   count:=0
   for _, row := range c.Rules { if strings.Contains(strings.Join(row," "),a.MAC)&&row[len(row)-1]=="DROP" {count++} }
   if count!=1 { t.Fatal("missing initial guard",a,c) }
  }
 }
 raw,err:=EncodeCapabilityRecord(got);if err!=nil{t.Fatal(err)}
 decoded,err:=DecodeCapabilityRecord(raw);if err!=nil||!reflect.DeepEqual(decoded,got){t.Fatal(err)}
 // Caller input and plan may not alias committed record.
 lan.Local4[0]="192.0.3.0/24";plan.Final[0].Rules[0][0]="invalid"
 if err:=got.Validate();err!=nil { t.Fatal("record aliases proposal",err) }
 next:=got.Input;next.Devices=append([]routing.CapabilityRequest(nil),next.Devices...)
 next.Devices[0].Destination="wgc2"
 successor,_,err:=PrepareCapabilityCommit(got,next,130,140)
 if err!=nil||successor.Slot!="B"||len(successor.Ledger.IPv4)!=1||successor.Decisions["192.0.2.10"].LastSwitchUnix!=140{t.Fatal(successor,err)}
}

func TestInitialCapabilityRejectsInvalidScope(t *testing.T) {
 for _, name:=range []string{"empty","duplicate","alternate","wan","contained","no_lan4","no_lan6","bad_lan","zero_sample","future_sample","boot","intent","profile"} {
  t.Run(name,func(t *testing.T){
   in,lan:=initialCapabilityFixture();b,i,p,fp:=boot,strings.Repeat("a",64),"balanced",strings.Repeat("b",64)
   sample,now:=int64(110),int64(120)
   switch name {
   case "empty":in.Devices=nil
   case "duplicate":in.Devices[0]=in.Devices[1]
   case "alternate":in.Devices[0].Destination="wgc2"
   case "wan":in.Devices[0].Destination="wan";in.WAN4,in.WAN6="ppp0","ppp0"
   case "contained":in.Devices[0].IPv6=routing.IPv6Contain
   case "no_lan4":lan.Local4=nil
   case "no_lan6":lan.Local6=nil
   case "bad_lan":lan.Interface="br1"
   case "zero_sample":sample=0
   case "future_sample":sample=121
   case "boot":b=""
   case "intent":i=""
   case "profile":p=""
   }
   got,plan,err:=PrepareInitialCapabilityRecord(b,i,p,fp,in,lan,sample,now)
   if err==nil||!reflect.DeepEqual(got,CapabilityRecord{})||!reflect.DeepEqual(plan,firewall.Plan{}){t.Fatal("invalid initial plan accepted",got,plan,err)}
  })
 }
}
