// Package control serializes Nexus writers and records recovery evidence
// before an operation can change kernel state. No live CLI calls it yet.
package control

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
	"github.com/Allukardh/Merlin-Nexus/internal/firewall"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

const (
	Schema = 1
	DefaultJournal = "/tmp/nexus/transaction.json"
	maxJournalBytes = 2 << 20
)

var ErrRecoveryRequired = errors.New("unfinished Nexus transaction; verified recovery required")

type Record struct {
	Schema int `json:"schema"`
	Phase string `json:"phase"`
	UpdatedUnix int64 `json:"updated_unix"`
	Transition routing.Transition `json:"transition"`
	Before kernelrules.Ledger `json:"before"`
	After kernelrules.Ledger `json:"after"`
	Firewall *FirewallRecord `json:"firewall,omitempty"`
	Identity *RecoveryIdentity `json:"identity,omitempty"`
	Repair *RepairEvidence `json:"repair,omitempty"`
	Activation *ForwardPayload `json:"activation,omitempty"`
	InitialAbort *InitialAbortEvidence `json:"initial_abort,omitempty"`
	Retirement *ForwardPayload `json:"retirement,omitempty"`
	RetirementMode RetirementMode `json:"retirement_mode,omitempty"`
	Forward *ForwardPayload `json:"forward,omitempty"`
	PartialRemoval *PartialRemovalEvidence `json:"partial_removal,omitempty"`
	Stages []StageEvidence `json:"stages,omitempty"`
	Cancellation []StageEvidence `json:"cancellation,omitempty"`
	Result *routing.TransactionResult `json:"result,omitempty"`
}

func validPhase(s string)bool{
	switch s{
	case "partial_reverse_rules","partial_reverse_swap","partial_reverse_verify","partial_reverse_release","partial_reverse_cleanup","partial_reverse_final","partial_reverse_done","partial_prepare","partial_guard","partial_swap","partial_rules","partial_verify","partial_persist","partial_release","partial_cleanup","activate_abort_detach","activate_abort_rules","activate_abort_verify","activate_abort_release","activate_abort_cleanup","activate_cancel","activate_prepare","activate_guard","activate_rules","activate_attach","activate_verify","activate_persist","activate_release","activate_cleanup","retire_rollback","retire_rollback_release","retire_rollback_cleanup","retire_prepare","retire_guard","retire_rules","retire_detach","retire_verify","retire_persist","retire_release","retire_cleanup","forward_prepare","forward_guard","forward_rules","forward_attach","forward_verify","forward_persist","forward_release","forward_cleanup","begin","prepare","recheck","guard","ipv4","ipv6","verify","persist","restore","unguard","rollback_recovery","rollback_unguard","repair_prepare","repair_guard","repair_rules","repair_attach","repair_verify","repair_release","repair_cleanup","cleanup","recovery_required","finished":return true
	default:return false
	}
}

func (r Record) Validate()error{
	if r.Schema!=Schema || !validPhase(r.Phase) || r.UpdatedUnix<=0 || r.Transition.IntentFingerprint==""{return fmt.Errorf("invalid journal header")}
	if r.Transition.PreviousIntentFingerprint!=""&&(r.Transition.PreviousIntentFingerprint==r.Transition.IntentFingerprint||r.Identity==nil||r.Identity.BeforeAbsent){return fmt.Errorf("invalid changed-intent journal")}
	if err:=r.Before.Validate();err!=nil{return err}
	if err:=r.After.Validate();err!=nil{return err}
	if r.Identity!=nil {if err:=r.Identity.Validate();err!=nil{return err}}
	if err:=r.validateActivation();err!=nil{return err}
	if err:=r.validateRetirement();err!=nil{return err}
	if err:=r.validateForward();err!=nil{return err}
	if err:=r.validateRepairEvidence();err!=nil{return err}
	if err:=r.validateStages();err!=nil{return err}
	if err:=r.validateCancellation();err!=nil{return err}
	if err:=r.validateInitialAbort();err!=nil{return err}
	return r.validatePartialRemoval()
}

// RecordFingerprint binds an observation to the entire validated journal,
// including phase, ordered receipts and the immutable payload. It does not
// establish ownership or authorize recovery.
func RecordFingerprint(r Record)(string,error){
 if e:=r.Validate();e!=nil{return "",e}
 data,e:=json.Marshal(r);if e!=nil{return "",e}
 return fmt.Sprintf("%x",sha256.Sum256(data)),nil
}

// checkObservedJournal is called only under the control lock, immediately
// after loading the journal. nil is reserved for legacy internal callers;
// an explicit empty fingerprint is never treated as unbound.
func checkObservedJournal(r *Record,digest *string)error{
 if digest==nil{return nil}
 if *digest==""{return fmt.Errorf("observed journal fingerprint required")}
 if r==nil{return fmt.Errorf("observed journal disappeared")}
 got,e:=RecordFingerprint(*r);if e!=nil{return e}
 if got!=*digest{return fmt.Errorf("observed journal changed")}
 return nil
}

type FirewallRecord struct {
	Before []firewall.Chain `json:"before"`
	After firewall.Plan `json:"after"`
}

type Store struct{ Path string }

func (s Store) Load()(*Record,error){
	if s.Path==""{return nil,fmt.Errorf("empty journal path")}
	raw,err:=systemio.ReadStableRegular(s.Path,maxJournalBytes,true,false)
	if errors.Is(err,os.ErrNotExist){return nil,nil}
	if err!=nil{return nil,fmt.Errorf("invalid journal file shape or permissions: %w",err)}
	d:=json.NewDecoder(bytes.NewReader(raw));d.DisallowUnknownFields()
	var r Record
	if err=d.Decode(&r);err!=nil{return nil,err}
	var extra any
	if err=d.Decode(&extra);err!=io.EOF{return nil,fmt.Errorf("unexpected trailing journal data")}
	if err=r.Validate();err!=nil{return nil,err}
	return &r,nil
}

// Save atomically replaces the volatile journal and syncs its containing
// directory. The directory must be Nexus-private, and caller holds flock.
func (s Store) Save(r Record)error{
	if s.Path==""{return fmt.Errorf("empty journal path")}
	// The schema-1 writer must never reinterpret an explicit new schema,
	// or overwrite evidence it cannot decode. The caller holds the
	// shared control lock; this is not a substitute for phase/identity
	// checks by the transaction controller.
	if r.Schema!=0&&r.Schema!=Schema{return fmt.Errorf("unsupported journal write schema %d",r.Schema)}
	r.Schema=Schema
	r.UpdatedUnix=time.Now().Unix()
	if err:=r.Validate();err!=nil{return err}
	if _,err:=s.Load();err!=nil{return errors.Join(ErrRecoveryRequired,err)}
	dir:=filepath.Dir(s.Path)
	if err:=os.MkdirAll(dir,0700);err!=nil{return err}
	fi,err:=os.Lstat(dir)
	if err!=nil{return err}
	if !fi.IsDir() || fi.Mode().Perm()&0077!=0{return fmt.Errorf("journal directory is not private")}
	data,err:=json.MarshalIndent(r,"","  ");if err!=nil{return err}
	if len(data)+1>maxJournalBytes{return fmt.Errorf("journal exceeds limit")}
	f,err:=os.CreateTemp(dir,".transaction-*");if err!=nil{return err}
	tmp:=f.Name()
	defer os.Remove(tmp)
	defer f.Close()
	if _,err=f.Write(append(data,'\n'));err!=nil{return err}
	if err=f.Sync();err!=nil{return err}
	if err=f.Close();err!=nil{return err}
	if err=os.Rename(tmp,s.Path);err!=nil{return err}
	return syncDir(dir)
}

func syncDir(dir string)error{
	f,err:=os.Open(dir);if err!=nil{return err}
	defer f.Close()
	return f.Sync()
}

func (s Store) clear()error{
	// Preserve unknown, corrupt or future-format recovery evidence.
	// Only a controller that has independently proved cleanup may call.
	if _,err:=s.Load();err!=nil{return errors.Join(ErrRecoveryRequired,err)}
	if err:=os.Remove(s.Path);err!=nil && !errors.Is(err,os.ErrNotExist){return err}
	return syncDir(filepath.Dir(s.Path))
}

// Assess classifies exact rule evidence only. It never mutates or authorizes
// automatic recovery; chains, guards, live intent and state need validation.
func (r Record) Assess(raw4,raw6 string)string{
	before:=r.Before.Verify(raw4,raw6)==nil
	after:=r.After.Verify(raw4,raw6)==nil
	switch{
	case before && after:return "both_rule_ledgers_match_guard_state_unverified"
	case before:return "before_rule_ledger_matches_guard_state_unverified"
	case after:return "after_rule_ledger_matches_guard_state_unverified"
	default:return "mixed_or_unknown_rule_state"
	}
}
