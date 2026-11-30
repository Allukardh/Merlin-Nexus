package runtime

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/firewall"
	"github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
)

func capabilityTransitionFixture(t *testing.T) CapabilityTransitionRequest {
	t.Helper()
	before:=routing.CapabilityInput{WAN4:"ppp0",WAN6:"ppp0",Devices:[]routing.CapabilityRequest{
		{Assignment:routing.Assignment{IP:"192.0.2.10",MAC:"02:00:00:00:00:10",Destination:"wan"},Base:"wgc1",IPv6:routing.IPv6Forward},
		{Assignment:routing.Assignment{IP:"192.0.2.11",MAC:"02:00:00:00:00:11",Destination:"wan"},Base:"wgc1",IPv6:routing.IPv6Forward},
		{Assignment:routing.Assignment{IP:"192.0.2.12",MAC:"02:00:00:00:00:12",Destination:"wgc2"},Base:"wgc2",IPv6:routing.IPv6Forward},
	}}
	after:=before
	after.Devices=append([]routing.CapabilityRequest(nil),before.Devices...)
	after.Devices[0].IPv6=routing.IPv6Contain
	p,err:=routing.ProjectCapabilities(before)
	if err!=nil { t.Fatal(err) }
	l,err:=kernelrules.PreviewCapabilityLedger(p,kernelrules.Ledger{})
	if err!=nil { t.Fatal(err) }
	return CapabilityTransitionRequest{Binding:CapabilityBinding{BootID:boot,IntentFingerprint:strings.Repeat("a",64),
		ProfileFingerprint:strings.Repeat("b",64),BeforeDigest:strings.Repeat("c",64),LastSampleUnix:100,SampleUnix:110,PreparedUnix:120},
		Before:before,After:after,LAN:firewall.LAN{Interface:"br0",Local6:[]string{"2001:db8:1::/64"}},
		Prior:kernelrules.Ledger{IPv4:l.IPv4,IPv6:l.IPv6}}
}

func TestCapabilityTransitionSharedLedgerIsNotNoOp(t *testing.T) {
	req:=capabilityTransitionFixture(t)
	p,err:=BuildCapabilityTransition(req)
	if err!=nil || p.Action!="guarded_change" || !reflect.DeepEqual(p.BeforeLedger,p.AfterLedger) ||
		!reflect.DeepEqual(p.TransitionFirewall.AffectedMACs,[]string{"02:00:00:00:00:10"}) ||
		len(p.TransitionFirewall.GuardIPv6)==0 || len(p.After.ContainedIPv6)!=1 {
		t.Fatalf("unexpected transition %+v / %v",p,err)
	}
	req.Before,req.After=req.After,req.Before
	restored,err:=BuildCapabilityTransition(req)
	if err!=nil || restored.Action!="guarded_change" || len(restored.After.ContainedIPv6)!=0 ||
		!reflect.DeepEqual(restored.TransitionFirewall.GuardIPv6,p.TransitionFirewall.GuardIPv6) {
		t.Fatalf("unexpected recovery %+v / %v",restored,err)
	}
	req.After=req.Before
	hold,err:=BuildCapabilityTransition(req)
	if err!=nil || hold.Action!="no_policy_change" || len(hold.TransitionFirewall.AffectedMACs)!=0 {
		t.Fatalf("unexpected hold %+v / %v",hold,err)
	}
}

func TestCapabilityTransitionRejectsUnboundOrInconsistentPrior(t *testing.T) {
	for _,name:=range []string{"boot","intent","profile","digest","replay","future","missing_rule","extra_rule","wrong_order","membership","base","empty","lan"} {
		t.Run(name,func(t *testing.T){
			req:=capabilityTransitionFixture(t)
			switch name {
			case "boot":req.Binding.BootID=""
			case "intent":req.Binding.IntentFingerprint=""
			case "profile":req.Binding.ProfileFingerprint=""
			case "digest":req.Binding.BeforeDigest=""
			case "replay":req.Binding.SampleUnix=req.Binding.LastSampleUnix
			case "future":req.Binding.PreparedUnix=req.Binding.SampleUnix-1
			case "missing_rule":req.Prior.IPv6=req.Prior.IPv6[:1]
			case "extra_rule":req.Prior.IPv6=append(req.Prior.IPv6,kernelrules.Rule{Family:kernelrules.V6,Priority:12101,Source:"all",Mark:0x10000,Table:"wgc1"})
			case "wrong_order":req.Prior.IPv4[0],req.Prior.IPv4[1]=req.Prior.IPv4[1],req.Prior.IPv4[0]
			case "membership":req.After.Devices=req.After.Devices[:2]
			case "base":req.After.Devices[0].Base="wgc3"
			case "empty":req.Before.Devices=nil;req.After.Devices=nil;req.Prior=kernelrules.Ledger{}
			case "lan":req.LAN.Interface="br1"
			}
			p,err:=BuildCapabilityTransition(req)
			if err==nil || !reflect.DeepEqual(p,CapabilityTransitionPreview{}) { t.Fatalf("invalid transition %+v / %v",p,err) }
		})
	}
}

func TestCapabilityEnvelopeReconstructionAndTamperRefusal(t *testing.T) {
	raw,err:=EncodeCapabilityTransition(capabilityTransitionFixture(t))
	if err!=nil { t.Fatal(err) }
	e,err:=DecodeCapabilityTransition(raw)
	if err!=nil || e.Preview.Action!="guarded_change" { t.Fatalf("%+v / %v",e,err) }
	for _,name:=range []string{"schema","kind","action","mark","affected","guard","identity","ledger"} {
		t.Run(name,func(t *testing.T){
			v,err:=DecodeCapabilityTransition(raw)
			if err!=nil { t.Fatal(err) }
			switch name {
			case "schema":v.Schema=1
			case "kind":v.Kind="runtime"
			case "action":v.Preview.Action="no_policy_change"
			case "mark":v.Preview.After.RoutedIPv6[0].Mark=0
			case "affected":v.Preview.TransitionFirewall.AffectedMACs=nil
			case "guard":v.Preview.TransitionFirewall.GuardIPv6=nil
			case "identity":v.Preview.After.Managed[0].MAC="02:00:00:00:00:ff"
			case "ledger":v.Preview.AfterLedger.IPv6=nil
			}
			data,err:=json.Marshal(v)
			if err!=nil { t.Fatal(err) }
			if _,err=DecodeCapabilityTransition(data);err==nil { t.Fatal("tampered preview accepted") }
		})
	}
	for _,bad:=range [][]byte{
		append([]byte(" "),raw...),append(append([]byte(nil),raw...),[]byte("{}")...),
		append([]byte(`{"schema":2,`),raw[1:]...),
		append([]byte(`{"unknown":true,`),raw[1:]...),
	} {
		if _,err=DecodeCapabilityTransition(bad);err==nil { t.Fatal("noncanonical envelope accepted") }
	}
}

func TestCapabilityEnvelopeLegacyStoreRefusesAndPreserves(t *testing.T) {
	raw,err:=EncodeCapabilityTransition(capabilityTransitionFixture(t))
	if err!=nil { t.Fatal(err) }
	s:=Store{Path:filepath.Join(t.TempDir(),"private","committed.json")}
	if err=os.MkdirAll(filepath.Dir(s.Path),0700);err!=nil { t.Fatal(err) }
	if err=os.WriteFile(s.Path,raw,0600);err!=nil { t.Fatal(err) }
	if _,err=s.Load(boot);err==nil { t.Fatal("legacy store accepted preview") }
	if err=s.Save(record(t),boot);err==nil { t.Fatal("legacy store overwrote preview") }
	got,err:=os.ReadFile(s.Path)
	if err!=nil || !bytes.Equal(got,raw) { t.Fatal("preview not preserved",err) }
}
