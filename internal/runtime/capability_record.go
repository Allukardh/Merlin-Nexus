package runtime

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"strings"

	"github.com/Allukardh/Merlin-Nexus/internal/decision"
	"github.com/Allukardh/Merlin-Nexus/internal/firewall"
	"github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
)

// CapabilityRecord defines the proposed committed format. No writer or
// native executor consumes it yet. Schema 1 remains the operational format.
const CapabilityRecordSchema = 2
const capabilityRecordKind = "capability_committed"

type CapabilityRecord struct {
	Schema int `json:"schema"`
	Kind string `json:"kind"`
	BootID string `json:"boot_id"`
	IntentFingerprint string `json:"intent_fingerprint"`
	Profile string `json:"profile"`
	ProfileFingerprint string `json:"profile_fingerprint"`
	CommittedUnix int64 `json:"committed_unix"`
	LastSampleUnix int64 `json:"last_sample_unix"`
	Slot string `json:"slot"`
	Input routing.CapabilityInput `json:"input"`
	LAN firewall.LAN `json:"lan"`
	Ledger kernelrules.Ledger `json:"ledger"`
	Chains []firewall.Chain `json:"chains"`
	Decisions map[string]decision.AdaptiveState `json:"decisions"`
}

// Canonicalize only relevant WAN interfaces, using the validated rows.
// Preserve the full managed inventory even when there are no IPv6 targets.
func canonicalCapabilityInput(p routing.CapabilityProjection) (routing.CapabilityInput,error) {
	c,err:=p.Components()
	if err!=nil { return routing.CapabilityInput{},err }
	var in routing.CapabilityInput
	for _,v:=range c.Managed {
		in.Devices=append(in.Devices,routing.CapabilityRequest{Assignment:v.Assignment,Base:v.Base,IPv6:v.IPv6})
		if v.Destination=="wan" {
			in.WAN4=v.IPv4Egress
			if v.IPv6==routing.IPv6Forward { in.WAN6=v.IPv6Egress }
		}
	}
	return in,nil
}

func capabilityFinalChains(p routing.CapabilityProjection,lan firewall.LAN,slot string) ([]firewall.Chain,error) {
	if slot!="A"&&slot!="B" { return nil,fmt.Errorf("invalid committed slot") }
	f,err:=firewall.PreviewCapabilityFirewall(p,p,lan)
	if err!=nil { return nil,err }
	chains:=[]firewall.Chain{
		{Binary:"iptables",Table:"filter",Parent:"FORWARD",Name:"NX4F"+slot,Rules:f.FinalIPv4},
		{Binary:"ip6tables",Table:"filter",Parent:"FORWARD",Name:"NX6F"+slot,Rules:f.FinalIPv6},
		{Binary:"ip6tables",Table:"mangle",Parent:"PREROUTING",Name:"NX6M"+slot,Rules:f.IPv6Mark},
	}
	for _,c:=range chains { if err=c.Validate();err!=nil { return nil,err } }
	return chains,nil
}

func (r CapabilityRecord) Validate() error {
	if r.Schema!=CapabilityRecordSchema || r.Kind!=capabilityRecordKind ||
		!bootPattern.MatchString(r.BootID) || !digestPattern.MatchString(r.IntentFingerprint) ||
		!digestPattern.MatchString(r.ProfileFingerprint) || strings.TrimSpace(r.Profile)=="" ||
		r.CommittedUnix<=0 || r.LastSampleUnix<0 || r.LastSampleUnix>r.CommittedUnix {
		return fmt.Errorf("invalid capability record header")
	}
	p,err:=routing.ProjectCapabilities(r.Input)
	if err!=nil { return err }
	in,err:=canonicalCapabilityInput(p)
	if err!=nil { return err }
	if len(in.Devices)==0 || !reflect.DeepEqual(in,r.Input) || len(r.Decisions)!=len(in.Devices) {
		return fmt.Errorf("noncanonical or incomplete committed inventory")
	}
	rows,err:=routing.PreviewCapabilities(in);if err!=nil{return err}
	if err=validateCapabilityDecisions(r.Decisions,rows,r.CommittedUnix);err!=nil{return err}
	l,err:=kernelrules.PreviewCapabilityLedger(p,r.Ledger)
	if err!=nil { return err }
	if !sameRules(l.IPv4,r.Ledger.IPv4)||!sameRules(l.IPv6,r.Ledger.IPv6) { return fmt.Errorf("committed ledger mismatch") }
	chains,err:=capabilityFinalChains(p,r.LAN,r.Slot)
	if err!=nil { return err }
	if !reflect.DeepEqual(chains,r.Chains) { return fmt.Errorf("committed chain mismatch") }
	return nil
}

func validateCapabilityDecisions(states map[string]decision.AdaptiveState,rows []routing.CapabilityRow,now int64)error{
	if len(states)!=len(rows){return fmt.Errorf("incomplete decision coverage")}
	for _,v:=range rows {
		d,ok:=states[v.IP]
		if !ok || d.LastSwitchUnix<0 || d.LastSwitchUnix>now || d.PendingRuns<0 ||
			d.WANBadVPNRuns<0 || d.WANGoodVPNRuns<0 || d.ReturnStable<0 {
			return fmt.Errorf("invalid decision state")
		}
		for _,n:=range d.DegradeRuns { if n<0 { return fmt.Errorf("invalid degrade counter") } }
	}
	return nil
}

func EncodeCapabilityRecord(r CapabilityRecord) ([]byte,error) {
	if err:=r.Validate();err!=nil { return nil,err }
	raw,err:=json.Marshal(r)
	if err!=nil { return nil,err }
	if len(raw)>maxBytes { return nil,fmt.Errorf("capability record exceeds limit") }
	return raw,nil
}

func DecodeCapabilityRecord(raw []byte) (CapabilityRecord,error) {
	var r CapabilityRecord
	if len(raw)==0||len(raw)>maxBytes { return r,fmt.Errorf("invalid capability record length") }
	if err:=json.Unmarshal(raw,&r);err!=nil { return CapabilityRecord{},err }
	want,err:=EncodeCapabilityRecord(r)
	if err!=nil { return CapabilityRecord{},err }
	if !bytes.Equal(want,raw) { return CapabilityRecord{},fmt.Errorf("noncanonical capability record") }
	return r,nil
}

func CapabilityRecordDigest(r CapabilityRecord) (string,error) {
	raw,err:=EncodeCapabilityRecord(r)
	if err!=nil { return "",err }
	return fmt.Sprintf("%x",sha256.Sum256(raw)),nil
}

// PrepareCapabilityCommitFromLegacy constructs exact proposed schema-2
// bytes from a validated legacy state. It does not commit or migrate.
func PrepareCapabilityCommitFromLegacy(r Record,after routing.CapabilityInput,sample,prepared int64, evaluated ...map[string]decision.AdaptiveState) (CapabilityRecord,[]byte,error) {
	raw,err:=EncodeLegacyCapabilityTransition(r,after,sample,prepared)
	if err!=nil { return CapabilityRecord{},nil,err }
	raw,err=bindCapabilityDecisions(raw,evaluated);if err!=nil{return CapabilityRecord{},nil,err}
	return prepareCapabilityCommit(raw,r.Profile,r.Kernel.Slot,r.Decisions,false)
}

// PrepareCapabilityCommit continues from a validated proposed schema-2
// state, preserving the actual digest and the recorded sample watermark.
func PrepareCapabilityCommit(r CapabilityRecord,after routing.CapabilityInput,sample,prepared int64, evaluated ...map[string]decision.AdaptiveState) (CapabilityRecord,[]byte,error) {
	digest,err:=CapabilityRecordDigest(r)
	if err!=nil { return CapabilityRecord{},nil,err }
	if prepared<r.CommittedUnix { return CapabilityRecord{},nil,fmt.Errorf("preparation predates committed record") }
	raw,err:=EncodeCapabilityTransition(CapabilityTransitionRequest{
		Binding:CapabilityBinding{BootID:r.BootID,IntentFingerprint:r.IntentFingerprint,ProfileFingerprint:r.ProfileFingerprint,
			BeforeDigest:digest,LastSampleUnix:r.LastSampleUnix,SampleUnix:sample,PreparedUnix:prepared},
		Before:r.Input,After:after,LAN:r.LAN,Prior:r.Ledger,
	})
	if err!=nil { return CapabilityRecord{},nil,err }
	raw,err=bindCapabilityDecisions(raw,evaluated);if err!=nil{return CapabilityRecord{},nil,err}
	return prepareCapabilityCommit(raw,r.Profile,r.Slot,r.Decisions,false)
}

// Compatibility callers omit evaluated state; integrated callers bind one
// complete map into the same canonical envelope. No second state format.
func bindCapabilityDecisions(raw []byte,evaluated []map[string]decision.AdaptiveState)([]byte,error){
	if len(evaluated)==0{return raw,nil}
	if len(evaluated)!=1{return nil,fmt.Errorf("one evaluated decision map required")}
	if evaluated[0]==nil{return raw,nil}
	e,err:=DecodeCapabilityTransition(raw);if err!=nil{return nil,err}
	e.Request.Decisions=evaluated[0]
	return EncodeCapabilityTransition(e.Request)
}

func prepareCapabilityCommit(raw []byte,profile,slot string,prior map[string]decision.AdaptiveState,stateOnly bool) (CapabilityRecord,[]byte,error) {
	var zero CapabilityRecord
	e,err:=DecodeCapabilityTransition(raw)
	if err!=nil { return zero,nil,err }
	if stateOnly{
		if e.Preview.Action!="no_policy_change"||e.Request.Decisions==nil{return zero,nil,fmt.Errorf("explicit no-policy-change decisions required")}
	}else if e.Preview.Action!="guarded_change" { return zero,nil,fmt.Errorf("no-op requires separate state-only handling") }
	p,err:=routing.ProjectCapabilities(e.Request.After)
	if err!=nil { return zero,nil,err }
	in,err:=canonicalCapabilityInput(p)
	if err!=nil { return zero,nil,err }
	nextSlot:="A"
	if slot=="A" { nextSlot="B" } else if slot!="B" { return zero,nil,fmt.Errorf("invalid prior slot") }
	if stateOnly{nextSlot=slot}
	chains,err:=capabilityFinalChains(p,e.Request.LAN,nextSlot)
	if err!=nil { return zero,nil,err }
	id:=e.Request.Binding
	states:=make(map[string]decision.AdaptiveState,len(prior))
	for i,v:=range e.Preview.After.Managed {
		d,ok:=prior[v.IP]
		if !ok { return zero,nil,fmt.Errorf("missing prior decision") }
		old:=e.Preview.Before.Managed[i]
		if e.Request.Decisions!=nil{
			next:=e.Request.Decisions[v.IP]
			want:=d.LastSwitchUnix
			if old.Destination!=v.Destination{want=id.PreparedUnix}
			if next.LastSwitchUnix!=want{return zero,nil,fmt.Errorf("evaluated switch clock differs from actual destination change")}
			d=next
		}
		d.DegradeRuns=maps.Clone(d.DegradeRuns)
		d.QuarantineUntil=maps.Clone(d.QuarantineUntil)
		if old!=v {
			// Incompatible stability evidence must not survive a policy
			// change. Preserve quarantine and last destination-switch time
			// unless the destination itself changed.
			d.PendingVPN,d.PendingRuns="",0
			d.WANBadVPNRuns,d.WANGoodVPNRuns,d.ReturnStable=0,0,0
			d.DegradeRuns=nil
			if old.Destination!=v.Destination { d.LastSwitchUnix=id.PreparedUnix }
		}
		states[v.IP]=d
	}
	l:=e.Preview.AfterLedger
	r:=CapabilityRecord{Schema:CapabilityRecordSchema,Kind:capabilityRecordKind,BootID:id.BootID,
		IntentFingerprint:id.IntentFingerprint,Profile:profile,ProfileFingerprint:id.ProfileFingerprint,
		CommittedUnix:id.PreparedUnix,LastSampleUnix:id.SampleUnix,Slot:nextSlot,Input:in,LAN:e.Request.LAN,
		Ledger:kernelrules.Ledger{IPv4:l.IPv4,IPv6:l.IPv6},Chains:chains,Decisions:states}
	if err=r.Validate();err!=nil { return zero,nil,err }
	return r,raw,nil
}

// PrepareCapabilityStateOnly reconstructs a proposed schema-2 successor
// from the exact committed record and canonical no-policy-change envelope.
// It cannot migrate schema 1, change the active slot, or write any file.
func PrepareCapabilityStateOnly(r CapabilityRecord,raw []byte)(CapabilityRecord,error){
	var zero CapabilityRecord
	d,err:=CapabilityRecordDigest(r);if err!=nil{return zero,err}
	e,err:=DecodeCapabilityTransition(raw);if err!=nil{return zero,err}
	id:=e.Request.Binding
	if id.BeforeDigest!=d||id.BootID!=r.BootID||id.IntentFingerprint!=r.IntentFingerprint||
		id.ProfileFingerprint!=r.ProfileFingerprint||id.LastSampleUnix!=r.LastSampleUnix||
		id.PreparedUnix<r.CommittedUnix||!reflect.DeepEqual(e.Request.Before,r.Input)||
		!reflect.DeepEqual(e.Request.LAN,r.LAN)||!reflect.DeepEqual(e.Request.Prior,r.Ledger){
		return zero,fmt.Errorf("state-only envelope differs from exact prior")
	}
	next,_,err:=prepareCapabilityCommit(raw,r.Profile,r.Slot,r.Decisions,true)
	if err!=nil{return zero,err}
	if !reflect.DeepEqual(next.Input,r.Input)||!reflect.DeepEqual(next.Ledger,r.Ledger)||
		!reflect.DeepEqual(next.Chains,r.Chains)||next.Slot!=r.Slot||!reflect.DeepEqual(next.LAN,r.LAN){
		return zero,fmt.Errorf("state-only successor changed committed policy")
	}
	return next,nil
}
