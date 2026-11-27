package cycle

import (
 "fmt"

 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// priorOverlay proves an explicit previous IPv4 override, independent of
// the native base that the operator has since edited.
func priorOverlay(destination,table string)bool{
 if destination=="wan"{return table=="main"}
 return destination!=""&&table==destination
}

// intentRemovalScope partitions membership before any specialist proof.
// Missing prior members never become ordinary intent changes just
// because the partial removal proof fails. Identity migration is not
// a removal/addition pair, and mixed removal requires separate edits.
func intentRemovalScope(prior runtime.Record,s discovery.Snapshot)(removed,mixed bool,err error){
 old:=byIP(prior.Kernel.Assignments)
 oldMAC:=map[string]string{}
 for _,a:=range prior.Kernel.Assignments{
  m,e:=normalizedMAC(a.MAC);if e!=nil{return false,false,e}
  if _,ok:=oldMAC[m];ok{return false,false,fmt.Errorf("duplicate prior MAC")}
  oldMAC[m]=a.IP
 }
 seen,macs:=map[string]bool{},map[string]bool{}
 for _,h:=range s.Inventory.Hosts{
  m,e:=normalizedMAC(h.MAC);if e!=nil{return false,false,e}
  if seen[h.IPv4]||macs[m]{return false,false,fmt.Errorf("duplicate selected identity")}
  seen[h.IPv4]=true;macs[m]=true
  if a,ok:=old[h.IPv4];ok{
   want,e:=normalizedMAC(a.MAC);if e!=nil||m!=want{return false,false,fmt.Errorf("selected IP rebound")}
   if prior.Preferred[h.IPv4]!=h.Interface{mixed=true}
  }else{
   if _,ok:=oldMAC[m];ok{return false,false,fmt.Errorf("selected MAC moved to another IP")}
   mixed=true
  }
 }
 for ip:=range old{if !seen[ip]{removed=true}}
 return removed,mixed,nil
}
