// Package doctor exposes only diagnostic evidence; it never changes state.
package doctor
import(
 "context"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "strings"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/drift"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/routeverify"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)
type Paths struct{State,Journal,Hooks string}
func DefaultPaths()Paths{return Paths{runtime.DefaultPath,control.DefaultJournal,"/jffs/scripts"}}
type Report struct{
 Discovery discovery.Snapshot `json:"discovery"`
 Native preflight.Report `json:"native"`
 BootID string `json:"boot_id,omitempty"`
 State string `json:"state"`
 Journal string `json:"journal"`
 JournalEvidence string `json:"journal_evidence,omitempty"`
 JournalFingerprint string `json:"journal_fingerprint,omitempty"`
 RetirementMode control.RetirementMode `json:"retirement_mode,omitempty"`
 PartialMode control.RetirementMode `json:"partial_mode,omitempty"`
 PartialDirection string `json:"partial_direction,omitempty"`
 CancellationReceipts []control.StageEvidence `json:"cancellation_receipts,omitempty"`
 InitialAbort *control.InitialAbortEvidence `json:"initial_abort,omitempty"`
 InitialAbortShape string `json:"initial_abort_shape,omitempty"`
 RepairInitialAttached []string `json:"repair_initial_attached,omitempty"`
 JournalGuards []control.GuardEvidence `json:"journal_guards,omitempty"`
 JournalChains []control.ChainEvidence `json:"journal_chains,omitempty"`
 Drift *drift.Report `json:"drift,omitempty"`
 Forwarding *routeverify.Result `json:"forwarding,omitempty"`
 Issues []string `json:"issues"`
 ChecksPassed bool `json:"checks_passed"`
 ApplyEnabled bool `json:"apply_enabled"`
 Note string `json:"note"`
}
var hookNames=[]string{"firewall-start","wgclient-start","wgclient-stop","service-event-end","services-start","wan-start"}
func LegacyHooks(files systemio.FileReader,dir string)[]string{
 var issues []string
 for _,name:=range hookNames{
  raw,e:=files.ReadFile(filepath.Join(dir,name))
  if errors.Is(e,os.ErrNotExist){continue}
  if e!=nil{issues=append(issues,"hook inspection failed: "+name);continue}
  v:=strings.ToLower(string(raw))
  if strings.Contains(v,"mwg6")||strings.Contains(v,"merlin-wg-ipv6")||strings.Contains(v,"avpctl")||strings.Contains(v,"/jffs/addons/avp")||strings.Contains(v,"avp-cycle")||strings.Contains(v,"avp-eng"){issues=append(issues,"legacy hook reference: "+name)}
 }
 return issues
}
func Read(ctx context.Context,r systemio.Runner,files systemio.FileReader,paths Paths,now int64)Report{
 out:=Report{State:"unknown",Journal:"unknown",Note:"diagnostic only; no permission to apply; forwarded route simulation is not end-to-end packet evidence"}
 issue:=func(s string){out.Issues=append(out.Issues,s)}
 if r==nil||files==nil{issue("missing diagnostic adapters");return out}
 out.Discovery=discovery.Read(ctx,r,files,now)
 var ledger kernelrules.Ledger
 var chains []firewall.Chain
 var committed *runtime.Record
 id,e:=runtime.BootID(files)
 if e!=nil{issue("boot ID unavailable: "+e.Error())}else{
  out.BootID=id
  committed,e=(runtime.Store{Path:paths.State}).Load(id)
  if e!=nil{issue("committed state invalid: "+e.Error())}else if committed==nil{out.State="absent"}else{
   out.State="verified_file_shape"
   if committed.Idle{out.State="idle"}
   ledger,chains=committed.Kernel.Ledger,committed.Kernel.Chains
   if committed.IntentFingerprint!=out.Discovery.IntentFingerprint{issue("committed intent differs from current VPN Director")}
   if committed.CommittedUnix>now{issue("committed state timestamp in future")}
  }
 }
 j,e:=(control.Store{Path:paths.Journal}).Load()
 if e!=nil{issue("journal invalid: "+e.Error())}else if j==nil{out.Journal="absent"}else{
  out.Journal=j.Phase
  out.JournalFingerprint,e=control.RecordFingerprint(*j);if e!=nil{issue("journal fingerprint unavailable: "+e.Error())}
  if j.PartialRemoval!=nil{
   out.PartialMode=j.PartialRemoval.Mode
   out.PartialDirection="forward";if j.PartialRemoval.Reverse!=nil{out.PartialDirection="reverse"}
   issue("partial removal pending; recorded mode/direction only; dedicated inspection required")
  }
  if j.RetirementMode!=""{out.RetirementMode=j.RetirementMode;issue("expanded retirement evidence present; dedicated recovery required; production apply disabled")}
  if j.InitialAbort!=nil{
   out.InitialAbort=j.InitialAbort
   out.InitialAbortShape="unverified"
   if _,e:=control.InspectPendingInitialAbortStage(ctx,r,*j);e!=nil{issue("guarded initial abort shape: "+e.Error())}else{out.InitialAbortShape="verified_structure_only"}
   issue("guarded initial abort pending; dedicated recovery required; production apply disabled")
  }else if j.Activation!=nil&&control.GuardedInitialAbortPhase(j.Phase)&&out.Discovery.IntentFingerprint!=j.Transition.IntentFingerprint{
   issue("initial activation intent changed; dedicated guarded-abort eligibility must be verified")
  }
  if j.Phase=="activate_cancel"{out.CancellationReceipts=append([]control.StageEvidence(nil),j.Cancellation...);issue("explicit initial cancellation pending; automatic recovery not authorized")}
  out.JournalEvidence=j.Assess(out.Discovery.Rules4,out.Discovery.Rules6)
  out.JournalChains=j.AssessChains(ctx,firewall.Driver{Runner:r})
  out.JournalGuards=j.AssessGuards(ctx,firewall.Driver{Runner:r})
  if j.Repair!=nil{out.RepairInitialAttached=append([]string(nil),j.Repair.InitialAttached...)}
  issue("unfinished transaction; recovery must be verified")
 }
 out.Native=preflight.Audit(ctx,r,out.Discovery,ledger,chains)
 out.Issues=append(out.Issues,out.Native.Issues...)
 out.Issues=append(out.Issues,LegacyHooks(files,paths.Hooks)...)
 if committed!=nil{
  report:=drift.Read(ctx,r,ledger,chains)
  out.Drift=&report
  if report.Classification!="intact"{issue("committed kernel drift: "+report.Classification)}
  d:=firewall.Driver{Runner:r}
  for _,c:=range chains{
   o,e:=d.Inspect(ctx,c)
   if e!=nil||!o.Complete||!o.Attached||!o.First{issue(fmt.Sprintf("committed chain missing, changed or not first: %s",c.Name))}
  }
  if !committed.Idle{
  ev,e:=routeverify.Verify(ctx,r,committed.Projection,committed.LAN.Interface,"1.1.1.1","2606:4700:4700::1111")
  out.Forwarding=&ev
  if e!=nil||!ev.Complete{issue("forwarded route simulation incomplete")}
  }
 }
 if ctx.Err()!=nil{issue(ctx.Err().Error())}
 out.ChecksPassed=len(out.Issues)==0&&out.Native.Ready
 return out
}
