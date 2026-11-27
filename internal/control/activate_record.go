package control

import("bytes";"fmt";"strings")
func(r Record)validateActivation()error{
 if strings.HasPrefix(r.Phase,"activate_")!=(r.Activation!=nil){return fmt.Errorf("activation phase/payload mismatch")}
 if r.Activation==nil{return nil}
 f:=r.Activation
 if r.Forward!=nil||r.Retirement!=nil||r.Repair!=nil||r.Identity==nil||r.Identity.BeforeDigest==r.Identity.AfterDigest||r.Firewall==nil||r.Result!=nil||!f.GuardProtocol{return fmt.Errorf("incomplete activation identity")}
 if len(r.Transition.Previous)!=0||len(r.Transition.Desired)==0||len(r.Before.IPv4)+len(r.Before.IPv6)+len(r.After.IPv4)!=0||len(r.After.IPv6)==0||len(r.Firewall.Before)!=0||len(r.Firewall.After.Final)!=3||len(r.Firewall.After.Temporary)!=2||len(r.Firewall.After.AffectedMACs)!=len(r.Transition.Desired){return fmt.Errorf("invalid activation scope")}
 if r.Identity.BeforeAbsent{
  if !bytes.Equal(bytes.TrimSpace(f.Before),[]byte("null"))||r.Transition.PreviousIntentFingerprint!=""{return fmt.Errorf("bootstrap must encode absent prior")}
 }else{
  x,e:=compactDigest(f.Before);if e!=nil{return e}
  if x!=r.Identity.BeforeDigest||r.Transition.PreviousIntentFingerprint==""{return fmt.Errorf("activation prior digest or intent mismatch")}
 }
 y,e:=compactDigest(f.After);if e!=nil{return e}
 if y!=r.Identity.AfterDigest{return fmt.Errorf("activation digest mismatch")}
 preGuard:=r.Phase=="activate_prepare"||r.Phase=="activate_cancel"
 if len(f.Guards)>2||(preGuard&&len(f.Guards)!=0){return fmt.Errorf("invalid activation guard count")}
 for i,v:=range f.Guards{if v.Name!=r.Firewall.After.Temporary[i].Name||(v.Status!="started"&&v.Status!="attached")||(i<len(f.Guards)-1&&v.Status!="attached"){return fmt.Errorf("invalid activation guard receipt")}}
 if !preGuard{
  if len(r.Stages)!=5{return fmt.Errorf("incomplete activation stages")}
  for _,v:=range r.Stages{if v.Status!="created_complete"{return fmt.Errorf("unconfirmed activation stage")}}
 }
 if !preGuard&&r.Phase!="activate_guard"&&(len(f.Guards)!=2||f.Guards[1].Status!="attached"){return fmt.Errorf("incomplete activation guards")}
 return nil
}
