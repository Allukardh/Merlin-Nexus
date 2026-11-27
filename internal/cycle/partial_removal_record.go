package cycle

import(
 "bytes"
 "encoding/json"
 "fmt"
 "io"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// PartialRemovalRecord creates canonical advisory evidence, not a
// journal write. The two immutable records bind all retained history.
func PartialRemovalRecord(q PartialRemovalPlan)(control.Record,error){
 var out control.Record
 if e:=validatePartialRemovalPlan(q);e!=nil{return out,e}
 a,b:=q.Before,q.After
 x,e:=runtime.Digest(a);if e!=nil{return out,e};y,e:=runtime.Digest(b);if e!=nil{return out,e}
 rawA,e:=json.Marshal(a);if e!=nil{return out,e};rawB,e:=json.Marshal(b);if e!=nil{return out,e}
 out=control.Record{Schema:control.Schema,Phase:"partial_prepare",UpdatedUnix:b.CommittedUnix,Transition:routing.Transition{IntentFingerprint:b.IntentFingerprint,PreviousIntentFingerprint:a.IntentFingerprint,Previous:a.Kernel.Assignments,Desired:b.Kernel.Assignments},Before:a.Kernel.Ledger,After:b.Kernel.Ledger,Identity:&control.RecoveryIdentity{BootID:a.BootID,BeforeDigest:x,AfterDigest:y},Firewall:&control.FirewallRecord{Before:a.Kernel.Chains,After:q.Firewall},PartialRemoval:&control.PartialRemovalEvidence{Before:rawA,After:rawB,Mode:q.Scope.Mode}}
 return out,out.Validate()
}

// DecodePartialRemoval refuses noncanonical retained history, changed
// membership, ledger or firewall evidence independently of raw digests.
func DecodePartialRemoval(r control.Record)(PartialRemovalPlan,error){
 var out PartialRemovalPlan
 if e:=r.Validate();e!=nil{return out,e}
 if r.PartialRemoval==nil{return out,fmt.Errorf("partial removal evidence required")}
 decode:=func(raw json.RawMessage,v *runtime.Record)error{
  d:=json.NewDecoder(bytes.NewReader(raw));d.DisallowUnknownFields()
  if e:=d.Decode(v);e!=nil{return e};var extra any;if e:=d.Decode(&extra);e!=io.EOF{return fmt.Errorf("trailing partial removal payload")}
  return v.Validate()
 }
 var a,b runtime.Record
 if e:=decode(r.PartialRemoval.Before,&a);e!=nil{return out,e};if e:=decode(r.PartialRemoval.After,&b);e!=nil{return out,e}
 keep:=map[string]bool{};for _,v:=range b.Kernel.Assignments{keep[v.IP]=true}
 q,e:=partialRemovalPair(a,keep,b.IntentFingerprint,b.CommittedUnix);if e!=nil{return out,e}
 if !reflect.DeepEqual(q.After,b){return out,fmt.Errorf("partial removal desired policy differs from canonical retained subset")}
 expected,e:=PartialRemovalRecord(q);if e!=nil{return out,e}
 if !reflect.DeepEqual(expected.Identity,r.Identity)||!reflect.DeepEqual(expected.Transition,r.Transition)||!reflect.DeepEqual(expected.Before,r.Before)||!reflect.DeepEqual(expected.After,r.After)||!reflect.DeepEqual(expected.Firewall,r.Firewall)||expected.PartialRemoval.Mode!=r.PartialRemoval.Mode{return out,fmt.Errorf("partial removal canonical journal mismatch")}
 return q,nil
}
