package control

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

const CapabilityJournalSchema = 2

// CapabilityJournal is the schema-2 payload for the SAME journal path.
// The legacy Store.Load, Save and clear must refuse it. There is intentionally
// no schema-2 writer yet. The typed cycle adapter must reconstruct all
// policy from the committed records before any future execution.
type CapabilityJournal struct {
	Schema int `json:"schema"`
	Kind string `json:"kind"`
	Phase string `json:"phase"`
	UpdatedUnix int64 `json:"updated_unix"`
	Identity RecoveryIdentity `json:"identity"`
	Before json.RawMessage `json:"before"`
	After json.RawMessage `json:"after"`
	Envelope json.RawMessage `json:"envelope"`
	EnvelopeDigest string `json:"envelope_digest"`
	BeforeLedger kernelrules.Ledger `json:"before_ledger"`
	AfterLedger kernelrules.Ledger `json:"after_ledger"`
	Firewall FirewallRecord `json:"firewall"`
	Stages []StageEvidence `json:"stages,omitempty"`
	Guards []StageEvidence `json:"guards,omitempty"`
	Releases []StageEvidence `json:"releases,omitempty"`
	Cleanup []StageEvidence `json:"cleanup,omitempty"`
	NativeReturnIntent string `json:"native_return_intent,omitempty"`
	InitialRules []StageEvidence `json:"initial_rules,omitempty"`
	InitialAttachments []StageEvidence `json:"initial_attachments,omitempty"`
	InitialRollback *InitialRollbackEvidence `json:"initial_rollback,omitempty"`
}

func (r CapabilityJournal) Validate() error {
	if r.Identity.BeforeAbsent { return r.validateInitialPreparation() }
	if r.Schema!=CapabilityJournalSchema || r.Kind!="capability_transaction" || r.UpdatedUnix<=0 ||
		r.Identity.BeforeAbsent || r.Identity.BeforeDigest==r.Identity.AfterDigest || r.NativeReturnIntent!="" || len(r.InitialRules)!=0 || len(r.InitialAttachments)!=0 || r.InitialRollback!=nil {
		return fmt.Errorf("invalid capability journal header")
	}
	if err:=r.Identity.Validate();err!=nil { return err }
	for _,v:=range []struct{raw json.RawMessage; digest string}{
		{r.Before,r.Identity.BeforeDigest},{r.After,r.Identity.AfterDigest},{r.Envelope,r.EnvelopeDigest},
	} {
		d,err:=compactDigest(v.raw)
		if err!=nil||d!=v.digest { return fmt.Errorf("capability journal payload digest mismatch") }
	}
	if err:=r.BeforeLedger.Validate();err!=nil { return err }
	if err:=r.AfterLedger.Validate();err!=nil { return err }
	f:=r.Firewall
	if len(f.Before)!=3||len(f.After.Final)!=3||len(f.After.Temporary)!=2||len(f.After.AffectedMACs)==0 {
		return fmt.Errorf("incomplete capability firewall")
	}
	slot:=f.After.Slot
	if slot!="A"&&slot!="B" { return fmt.Errorf("invalid capability slot") }
	oldSlot:="A";if slot=="A" { oldSlot="B" }
	for i,prefix:=range []string{"NX4F","NX6F","NX6M"} {
		if f.Before[i].Name!=prefix+oldSlot||f.After.Final[i].Name!=prefix+slot {
			return fmt.Errorf("invalid final chain order")
		}
	}
	if f.After.Temporary[0].Name!="NX4TX"||f.After.Temporary[1].Name!="NX6TX" { return fmt.Errorf("invalid guard order") }
	// Reuse the existing exact descriptor and ordered stage checks, not
	// the schema-1 transaction admission or recovery entrypoints.
	legacyShape:=Record{Firewall:&f,Stages:r.Stages}
	if err:=legacyShape.validateStages();err!=nil { return err }
	allStaged:=len(r.Stages)==5
	for _,v:=range r.Stages { allStaged=allStaged&&v.Status=="created_complete" }
	ordered:=func(receipts []StageEvidence,done string) error {
		if len(receipts)>2 { return fmt.Errorf("too many guard receipts") }
		for i,v:=range receipts {
			if v.Name!=f.After.Temporary[i].Name || (v.Status!="started"&&v.Status!=done) ||
				(i<len(receipts)-1&&v.Status!=done) { return fmt.Errorf("invalid ordered guard receipt") }
		}
		return nil
	}
	if err:=ordered(r.Guards,"attached");err!=nil { return err }
	if err:=ordered(r.Releases,"detached");err!=nil { return err }
	// Cleanup is ordered over the inactive final slot, then detached guards.
	names:=r.CleanupNames()
	if len(r.Cleanup)>len(names){return fmt.Errorf("cleanup outside phase or too many receipts")}
	for i,v:=range r.Cleanup{
		if v.Name!=names[i]||(v.Status!="started"&&v.Status!="deleted")||
			(i<len(r.Cleanup)-1&&v.Status!="deleted"){return fmt.Errorf("invalid ordered cleanup receipt")}
	}
	allGuarded:=len(r.Guards)==2&&r.Guards[1].Status=="attached"
	allReleased:=len(r.Releases)==2&&r.Releases[1].Status=="detached"
	switch r.Phase {
	case "capability_prepare":
		if len(r.Guards)!=0||len(r.Releases)!=0 { return fmt.Errorf("premature guard receipt") }
	case "capability_guard":
		if !allStaged||len(r.Releases)!=0 { return fmt.Errorf("incomplete staging or premature release") }
	case "capability_apply","capability_verify","capability_persist","capability_rollback":
		if !allStaged||!allGuarded||len(r.Releases)!=0 { return fmt.Errorf("guarded phase requires both confirmed guards") }
	case "capability_release_after","capability_release_before":
		if !allStaged||!allGuarded { return fmt.Errorf("release requires historical guard receipts") }
	case "capability_cleanup_after","capability_cleanup_before":
		if !allStaged||!allGuarded||!allReleased { return fmt.Errorf("cleanup requires confirmed release") }
	default:
		return fmt.Errorf("unknown capability journal phase")
	}
	return nil
}

// CleanupNames identifies the exact retired slot and both temporary guards.
// It is a documentary scope, not proof that any chain is detached or owned.
// An incomplete descriptor cannot supply cleanup names.
func (r CapabilityJournal) CleanupNames() []string {
	var names []string
	switch r.Phase {
	case "capability_cleanup_after":
		if len(r.Firewall.Before)!=3{return nil}
		for _,c:=range r.Firewall.Before{names=append(names,c.Name)}
	case "capability_cleanup_before":
		if len(r.Firewall.After.Final)!=3{return nil}
		for _,c:=range r.Firewall.After.Final{names=append(names,c.Name)}
	default:return nil
	}
	if len(r.Firewall.After.Temporary)!=2{return nil}
	for _,c:=range r.Firewall.After.Temporary{names=append(names,c.Name)}
	return names
}

// EncodeCapabilityJournal encodes an offline journal record, not a write.
func EncodeCapabilityJournal(r CapabilityJournal) ([]byte,error) {
	if err:=r.Validate();err!=nil { return nil,err }
	raw,err:=json.Marshal(r)
	if err!=nil { return nil,err }
	if len(raw)>maxJournalBytes { return nil,fmt.Errorf("capability journal exceeds limit") }
	return raw,nil
}

func DecodeCapabilityJournal(raw []byte) (CapabilityJournal,error) {
	var r CapabilityJournal
	if len(raw)==0||len(raw)>maxJournalBytes { return r,fmt.Errorf("invalid capability journal length") }
	if err:=json.Unmarshal(raw,&r);err!=nil { return CapabilityJournal{},err }
	want,err:=EncodeCapabilityJournal(r)
	if err!=nil { return CapabilityJournal{},err }
	if !bytes.Equal(want,raw) { return CapabilityJournal{},fmt.Errorf("noncanonical capability journal") }
	return r,nil
}

func CapabilityJournalFingerprint(r CapabilityJournal) (string,error) {
	raw,err:=EncodeCapabilityJournal(r)
	if err!=nil { return "",err }
	return fmt.Sprintf("%x",sha256.Sum256(raw)),nil
}

// LoadCapability reads from the existing Store.Path without changing it.
// Only explicit callers may use this reader; the legacy Load still refuses
// schema 2. A successful structural read does not authorize recovery.
func (s Store) LoadCapability() (*CapabilityJournal,error) {
	if s.Path=="" { return nil,fmt.Errorf("empty journal path") }
	raw,err:=systemio.ReadStableRegular(s.Path,maxJournalBytes,true,false)
	if errors.Is(err,os.ErrNotExist) { return nil,nil }
	if err!=nil { return nil,err }
	r,err:=DecodeCapabilityJournal(raw)
	if err!=nil { return nil,errors.Join(ErrRecoveryRequired,err) }
	return &r,nil
}

// Initial preparation is the same journal format/path, with an explicit
// absent prior and no ordinary transition envelope. Ordered detached-stage
// and ordered initial guard receipts are supported, never commitment. Cycle reconstruction
// independently verifies the complete first record and firewall plan.
func (r CapabilityJournal) validateInitialPreparation() error {
 if r.Phase=="capability_initial_rollback"{_,err:=r.InitialRollbackSource();return err}
 if r.InitialRollback!=nil{
  if r.Phase!="capability_initial_return"&&r.Phase!="capability_initial_return_cleanup"{return fmt.Errorf("unexpected initial rollback evidence")}
  if _,err:=r.InitialRollbackSource();err!=nil{return err}
  // Validate the existing return grammar independently of historical
  // application receipts. Only a complete rollback may reach this view.
  view:=r
  view.InitialRollback=nil;view.InitialRules=nil;view.InitialAttachments=nil
  return view.validateInitialPreparation()
 }
 if r.Schema != CapabilityJournalSchema || r.Kind != "capability_initial_transaction" ||
  (r.Phase != "capability_initial_prepare" && r.Phase != "capability_initial_guard" && r.Phase != "capability_initial_cancel" && r.Phase != "capability_initial_return" && r.Phase != "capability_initial_return_cleanup" && r.Phase != "capability_initial_rules" && r.Phase != "capability_initial_attach") || r.UpdatedUnix <= 0 ||
  !bytes.Equal(r.Before, []byte("null")) || !bytes.Equal(r.Envelope, []byte("null")) ||
  r.EnvelopeDigest != "" || len(r.BeforeLedger.IPv4) != 0 || len(r.BeforeLedger.IPv6) != 0 ||
  (r.Phase!="capability_initial_return"&&r.Phase!="capability_initial_return_cleanup"&&(len(r.Releases)!=0||r.NativeReturnIntent!="")) || (r.Phase!="capability_initial_cancel"&&r.Phase!="capability_initial_return_cleanup"&&len(r.Cleanup)!=0) || (r.Phase!="capability_initial_rules"&&r.Phase!="capability_initial_attach"&&len(r.InitialRules)!=0) || (r.Phase!="capability_initial_attach"&&len(r.InitialAttachments)!=0) {
  return fmt.Errorf("invalid initial capability preparation")
 }
 if err := r.Identity.Validate(); err != nil { return err }
 d, err := compactDigest(r.After)
 if err != nil || d != r.Identity.AfterDigest { return fmt.Errorf("initial successor digest mismatch") }
 if err := r.AfterLedger.Validate(); err != nil { return err }
 f := r.Firewall
 if len(f.Before) != 0 || f.After.Slot != "A" || len(f.After.Final) != 3 ||
  len(f.After.Temporary) != 2 || len(f.After.AffectedMACs) == 0 {
  return fmt.Errorf("incomplete initial capability firewall")
 }
 for i, prefix := range []string{"NX4F", "NX6F", "NX6M"} {
  if f.After.Final[i].Name != prefix+"A" { return fmt.Errorf("invalid initial final chain order") }
 }
 if f.After.Temporary[0].Name != "NX4TX" || f.After.Temporary[1].Name != "NX6TX" {
  return fmt.Errorf("invalid initial guard order")
 }
 if err := (Record{Firewall: &f, Stages:r.Stages}).validateStages(); err != nil { return err }
 if r.Phase == "capability_initial_prepare" {
  if len(r.Guards)!=0{return fmt.Errorf("premature initial guard receipt")}
  return nil
 }
 if r.Phase=="capability_initial_cancel"{
  if len(r.Guards)!=0||len(r.Cleanup)>len(r.Stages){return fmt.Errorf("invalid detached cancellation scope")}
  for _,v:=range r.Stages{if v.Status!="created_complete"{return fmt.Errorf("cancellation requires confirmed ownership")}}
  for i,v:=range r.Cleanup{
   if v.Name!=r.Stages[i].Name||(v.Status!="started"&&v.Status!="deleted")||(i<len(r.Cleanup)-1&&v.Status!="deleted"){return fmt.Errorf("invalid initial cleanup receipt")}
  }
  return nil
 }
 if len(r.Stages)!=5{return fmt.Errorf("initial guards require five completed stages")}
 for _,v:=range r.Stages{if v.Status!="created_complete"{return fmt.Errorf("initial guards require complete stages")}}
 if len(r.Guards)>2{return fmt.Errorf("too many initial guard receipts")}
 for i,v:=range r.Guards{
  if v.Name!=f.After.Temporary[i].Name||(v.Status!="started"&&v.Status!="attached")||(i<len(r.Guards)-1&&v.Status!="attached"){
   return fmt.Errorf("invalid ordered initial guard receipt")
  }
 }
 if r.Phase=="capability_initial_return"||r.Phase=="capability_initial_return_cleanup"{
  if !digestPattern.MatchString(r.NativeReturnIntent)||len(r.Guards)==0||len(r.Releases)>len(r.Guards){return fmt.Errorf("invalid initial native return scope")}
  for _,v:=range r.Guards{if v.Status!="attached"{return fmt.Errorf("unconfirmed initial guard")}}
  for i,v:=range r.Releases{
   if v.Name!=r.Guards[i].Name||(v.Status!="started"&&v.Status!="detached")||(i<len(r.Releases)-1&&v.Status!="detached"){return fmt.Errorf("invalid ordered initial release receipt")}
  }
  if r.Phase=="capability_initial_return_cleanup"{
   if len(r.Releases)!=len(r.Guards)||len(r.Cleanup)>len(r.Stages){return fmt.Errorf("incomplete initial return release")}
   for _,v:=range r.Releases{if v.Status!="detached"{return fmt.Errorf("unconfirmed initial release")}}
   for i,v:=range r.Cleanup{
    if v.Name!=r.Stages[i].Name||(v.Status!="started"&&v.Status!="deleted")||(i<len(r.Cleanup)-1&&v.Status!="deleted"){return fmt.Errorf("invalid initial return cleanup receipt")}
   }
  }
 }
 if r.Phase=="capability_initial_rules"||r.Phase=="capability_initial_attach"{
  if len(r.Guards)!=2||r.Guards[1].Status!="attached"||len(r.AfterLedger.IPv4)!=0||len(r.InitialRules)>len(r.AfterLedger.IPv6){return fmt.Errorf("initial rules require both guards and IPv6-only ledger")}
  for i,v:=range r.InitialRules{
   if v.Name!=fmt.Sprint(r.AfterLedger.IPv6[i].Priority)||(v.Status!="started"&&v.Status!="installed")||(i<len(r.InitialRules)-1&&v.Status!="installed"){return fmt.Errorf("invalid initial rule receipt")}
  }
 }
 if r.Phase=="capability_initial_attach"{
  if len(r.InitialRules)!=len(r.AfterLedger.IPv6)||len(r.InitialAttachments)>len(f.After.Final){return fmt.Errorf("initial attachment requires full ledger")}
  for _,v:=range r.InitialRules{if v.Status!="installed"{return fmt.Errorf("unconfirmed initial rule")}}
  for i,v:=range r.InitialAttachments{
   if v.Name!=f.After.Final[i].Name||(v.Status!="started"&&v.Status!="attached")||(i<len(r.InitialAttachments)-1&&v.Status!="attached"){return fmt.Errorf("invalid initial final attachment receipt")}
  }
 }
 return nil
}

// InitialRollbackEvidence records the original documentary application
// and a reviewed interrupted effect, not a proof of kernel ownership.
// Approval and current native evidence are required by the cycle boundary.
type InitialRollbackEvidence struct{
 SourcePhase string `json:"source_phase"`
 SourceUnix int64 `json:"source_unix"`
 SourceDigest string `json:"source_digest"`
 CaptureDigest string `json:"capture_digest"`
 InterruptedPresent bool `json:"interrupted_present"`
 Removals []StageEvidence `json:"removals,omitempty"`
}

// InitialRollbackSource reconstructs the exact original journal without
// rewriting its started receipts into confirmed application receipts.
func(r CapabilityJournal)InitialRollbackSource()(CapabilityJournal,error){
 var zero CapabilityJournal
 e:=r.InitialRollback
 returning:=r.Phase=="capability_initial_return"||r.Phase=="capability_initial_return_cleanup"
 if !r.Identity.BeforeAbsent||(r.Phase!="capability_initial_rollback"&&!returning)||e==nil||
  (e.SourcePhase!="capability_initial_rules"&&e.SourcePhase!="capability_initial_attach")||
  e.SourceUnix<=0||r.UpdatedUnix<e.SourceUnix||!digestPattern.MatchString(e.SourceDigest)||!digestPattern.MatchString(e.CaptureDigest){
  return zero,fmt.Errorf("invalid initial rollback scope")
 }
 source:=r
 source.Phase=e.SourcePhase
 source.UpdatedUnix=e.SourceUnix
 source.InitialRollback=nil
 if returning{source.NativeReturnIntent="";source.Releases=nil;source.Cleanup=nil}
 d,err:=CapabilityJournalFingerprint(source)
 if err!=nil||d!=e.SourceDigest{return zero,fmt.Errorf("initial rollback source mismatch")}
 started:=0
 for _,rows:=range [][]StageEvidence{source.InitialRules,source.InitialAttachments}{for _,v:=range rows{if v.Status=="started"{started++}}}
 if started>1||e.InterruptedPresent&&started!=1{return zero,fmt.Errorf("invalid reviewed interrupted presence")}
 var names []string
 for _,rows:=range [][]StageEvidence{source.InitialAttachments,source.InitialRules}{
  for i:=len(rows)-1;i>=0;i--{v:=rows[i];if v.Status!="started"||e.InterruptedPresent{names=append(names,v.Name)}}
 }
 if len(e.Removals)>len(names){return zero,fmt.Errorf("too many initial rollback receipts")}
 for i,v:=range e.Removals{if v.Name!=names[i]||(v.Status!="started"&&v.Status!="removed")||(i<len(e.Removals)-1&&v.Status!="removed"){return zero,fmt.Errorf("invalid initial rollback removal receipt")}}
 if returning{
  if len(e.Removals)!=len(names){return zero,fmt.Errorf("native return requires complete rollback")}
  for _,v:=range e.Removals{if v.Status!="removed"{return zero,fmt.Errorf("unconfirmed rollback removal")}}
 }
 return source,nil
}
