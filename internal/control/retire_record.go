package control
import("fmt";"strings")
func(r Record)validateRetirement()error{
 if strings.HasPrefix(r.Phase,"retire_")!=(r.Retirement!=nil){return fmt.Errorf("retirement phase/payload mismatch")}
 if r.Retirement==nil{return nil}
 f:=r.Retirement
 if r.Forward!=nil||r.Repair!=nil||r.Identity==nil||r.Identity.BeforeAbsent||r.Identity.BeforeDigest==r.Identity.AfterDigest||r.Transition.PreviousIntentFingerprint==""||r.Firewall==nil||r.Result!=nil||!f.GuardProtocol{return fmt.Errorf("incomplete retirement evidence")}
 if len(r.Transition.Previous)!=1||len(r.Transition.Desired)!=0||len(r.Before.IPv4)!=1||len(r.Before.IPv6)!=1||len(r.After.IPv4)+len(r.After.IPv6)!=0||len(r.Firewall.Before)!=3||len(r.Firewall.After.Final)!=0||len(r.Firewall.After.Temporary)!=2||len(r.Firewall.After.AffectedMACs)!=1{return fmt.Errorf("invalid retirement scope")}
 x,e:=compactDigest(f.Before);if e!=nil{return e};y,e:=compactDigest(f.After);if e!=nil{return e}
 if x!=r.Identity.BeforeDigest||y!=r.Identity.AfterDigest{return fmt.Errorf("retirement digest mismatch")}
 if len(f.Guards)>2||(r.Phase=="retire_prepare"&&len(f.Guards)!=0){return fmt.Errorf("invalid retirement guard count")}
 for i,v:=range f.Guards{if v.Name!=r.Firewall.After.Temporary[i].Name||(v.Status!="started"&&v.Status!="attached")||(i<len(f.Guards)-1&&v.Status!="attached"){return fmt.Errorf("invalid retirement guard receipt")}}
 if r.Phase!="retire_prepare"{
  if len(r.Stages)!=2{return fmt.Errorf("incomplete retirement stages")}
  for _,v:=range r.Stages{if v.Status!="created_complete"{return fmt.Errorf("unconfirmed retirement stage")}}
 }
 if r.Phase!="retire_prepare"&&r.Phase!="retire_guard"&&(len(f.Guards)!=2||f.Guards[1].Status!="attached"){return fmt.Errorf("incomplete retirement guards")}
 return nil
}
