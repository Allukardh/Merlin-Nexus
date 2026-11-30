package cycle

import (
	"encoding/json"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/decision"
	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

func TestCapabilityJournalReconstructsEvaluatedDecisions(t *testing.T){
	j,_,_,_,_:=capabilityNativeFixture(t,false)
	var old runtime.Record
	if e:=json.Unmarshal(j.Before,&old);e!=nil{t.Fatal(e)}
	env,e:=runtime.DecodeCapabilityTransition(j.Envelope);if e!=nil{t.Fatal(e)}
	states:=map[string]decision.AdaptiveState{}
	for ip,d:=range old.Decisions{states[ip]=d}
	d:=states["192.0.2.11"]
	d.PendingVPN,d.PendingRuns="wgc3",1
	d.QuarantineUntil=map[string]int64{"wgc4":300}
	states["192.0.2.11"]=d
	_,raw,e:=runtime.PrepareCapabilityCommitFromLegacy(old,env.Request.After,110,120,states)
	if e!=nil{t.Fatal(e)}
	next,e:=PrepareCapabilityJournal(j.Before,raw)
	if e!=nil||ValidateCapabilityJournal(next)!=nil{t.Fatal(e)}
	r,e:=runtime.DecodeCapabilityRecord(next.After)
	if e!=nil||r.Decisions["192.0.2.11"].PendingRuns!=1||r.Decisions["192.0.2.11"].QuarantineUntil["wgc4"]!=300{t.Fatal(r,e)}
	next.After=j.After
	if ValidateCapabilityJournal(next)==nil{t.Fatal("unbound successor accepted")}
}
