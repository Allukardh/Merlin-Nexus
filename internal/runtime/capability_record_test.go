package runtime

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/routing"
)

func proposedCapabilityFixture(t *testing.T) (Record,CapabilityRecord,[]byte) {
	t.Helper()
	r:=legacyCapabilityFixture(t)
	d:=r.Decisions["192.0.2.10"]
	d.LastSwitchUnix=80
	d.PendingVPN,d.PendingRuns="wgc2",2
	d.QuarantineUntil=map[string]int64{"wgc3":200}
	r.Decisions["192.0.2.10"]=d
	in,err:=LegacyCapabilityInput(r)
	if err!=nil { t.Fatal(err) }
	in.Devices[0].IPv6=routing.IPv6Contain
	in.WAN6=""
	next,raw,err:=PrepareCapabilityCommitFromLegacy(r,in,110,120)
	if err!=nil { t.Fatal(err) }
	return r,next,raw
}

func TestCapabilityRecordLossRecoveryAndDigest(t *testing.T) {
	old,degraded,raw:=proposedCapabilityFixture(t)
	e,err:=DecodeCapabilityTransition(raw)
	if err!=nil { t.Fatal(err) }
	beforeDigest,err:=Digest(old)
	if err!=nil { t.Fatal(err) }
	d:=degraded.Decisions["192.0.2.10"]
	if degraded.Slot!="B"||degraded.LastSampleUnix!=110||degraded.Input.WAN6!=""||
		len(degraded.Ledger.IPv6)!=0||len(degraded.Chains[2].Rules)!=0||
		d.LastSwitchUnix!=80||d.PendingRuns!=0||d.QuarantineUntil["wgc3"]!=200||
		e.Request.Binding.BeforeDigest!=beforeDigest { t.Fatalf("incorrect degraded state %+v",degraded) }
	if old.Decisions["192.0.2.10"].PendingRuns!=2 { t.Fatal("prior changed") }
	encoded,err:=EncodeCapabilityRecord(degraded)
	if err!=nil { t.Fatal(err) }
	loaded,err:=DecodeCapabilityRecord(encoded)
	if err!=nil||!reflect.DeepEqual(loaded,degraded) { t.Fatalf("round trip %+v / %v",loaded,err) }
	digest,err:=CapabilityRecordDigest(loaded)
	if err!=nil { t.Fatal(err) }
	in,err:=LegacyCapabilityInput(old)
	if err!=nil { t.Fatal(err) }
	restored,raw,err:=PrepareCapabilityCommit(loaded,in,130,140)
	if err!=nil { t.Fatal(err) }
	e,err=DecodeCapabilityTransition(raw)
	if err!=nil||e.Request.Binding.BeforeDigest!=digest||restored.Slot!="A"||
		restored.Input.Devices[0].IPv6!=routing.IPv6Forward||!reflect.DeepEqual(restored.Chains,old.Kernel.Chains)||
		!reflect.DeepEqual(restored.Ledger,old.Kernel.Ledger) { t.Fatalf("incorrect restored state %+v / %v",restored,err) }
	if _,_,err=PrepareCapabilityCommit(loaded,loaded.Input,130,140);err==nil { t.Fatal("no-op admitted") }
	if _,_,err=PrepareCapabilityCommit(loaded,in,110,140);err==nil { t.Fatal("replay admitted") }
}

func TestCapabilityRecordRefusesTampering(t *testing.T) {
	for _,name:=range []string{"schema","kind","slot","ledger","chain","decision","scope","unneeded_wan6","empty"} {
		t.Run(name,func(t *testing.T){
			_,r,_:=proposedCapabilityFixture(t)
			switch name {
			case "schema":r.Schema=1
			case "kind":r.Kind=capabilityPreviewKind
			case "slot":r.Slot="A"
			case "ledger":r.Ledger.IPv4=nil
			case "chain":r.Chains[1].Rules=nil
			case "decision":delete(r.Decisions,"192.0.2.10")
			case "scope":r.LAN.Interface="br1"
			case "unneeded_wan6":r.Input.WAN6="ppp0"
			case "empty":r.Input.Devices=nil
			}
			if _,err:=EncodeCapabilityRecord(r);err==nil { t.Fatal("tampered record accepted") }
		})
	}
}

func TestCapabilityRecordLegacyStoreRefusesOverwrite(t *testing.T) {
	old,r,_:=proposedCapabilityFixture(t)
	raw,err:=EncodeCapabilityRecord(r)
	if err!=nil { t.Fatal(err) }
	s:=Store{Path:filepath.Join(t.TempDir(),"private","committed.json")}
	if err=os.MkdirAll(filepath.Dir(s.Path),0700);err!=nil { t.Fatal(err) }
	if err=os.WriteFile(s.Path,raw,0600);err!=nil { t.Fatal(err) }
	if _,err=s.Load(boot);err==nil { t.Fatal("legacy reader admitted new format") }
	if err=s.Save(old,boot);err==nil { t.Fatal("legacy writer overwrote new format") }
	got,err:=os.ReadFile(s.Path)
	if err!=nil||!bytes.Equal(got,raw) { t.Fatal("record lost",err) }
	if _,err=DecodeCapabilityRecord(append([]byte(" "),raw...));err==nil { t.Fatal("noncanonical bytes accepted") }
}

func TestCapabilityRecordDestinationChangeUpdatesSwitchClock(t *testing.T) {
	old,prior,_:=proposedCapabilityFixture(t)
	in,err:=LegacyCapabilityInput(old)
	if err!=nil { t.Fatal(err) }
	in.Devices[0].Destination="wgc1"
	in.WAN4,in.WAN6="",""
	next,_,err:=PrepareCapabilityCommit(prior,in,130,140)
	if err!=nil||next.Decisions["192.0.2.10"].LastSwitchUnix!=140||
		len(next.Ledger.IPv4)!=0||next.Input.Devices[0].Destination!="wgc1" {
		t.Fatalf("incorrect destination switch %+v / %v",next,err)
	}
}
