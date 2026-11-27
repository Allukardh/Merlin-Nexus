// Package runtime stores the verified operational state in RAM. It never
// authorizes kernel mutations; the caller must hold the shared control lock.
package runtime

import (
 "encoding/json"
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "reflect"
 "regexp"
 "strings"

 "github.com/Allukardh/Merlin-Nexus/internal/decision"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelbackend"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

const Schema=1
const DefaultPath="/tmp/nexus/committed.json"
const maxBytes=2<<20
var ErrDifferentBoot=errors.New("runtime state belongs to a different boot")
var bootPattern=regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var digestPattern=regexp.MustCompile(`^[0-9a-f]{64}$`)

type Record struct {
 Schema int `json:"schema"`
 BootID string `json:"boot_id"`
 IntentFingerprint string `json:"intent_fingerprint"`
 CommittedUnix int64 `json:"committed_unix"`
 LastSampleUnix int64 `json:"last_sample_unix"`
 Profile string `json:"profile"`
 ProfileFingerprint string `json:"profile_fingerprint,omitempty"`
 Preferred map[string]string `json:"preferred,omitempty"`
 Idle bool `json:"idle,omitempty"`
 Kernel kernelbackend.State `json:"kernel"`
 Projection routing.KernelProjection `json:"projection"`
 LAN firewall.LAN `json:"lan"`
 Decisions map[string]decision.AdaptiveState `json:"decisions"`
}
func BootID(files systemio.FileReader)(string,error){
 if files==nil{return "",fmt.Errorf("nil file reader")}
 raw,e:=files.ReadFile("/proc/sys/kernel/random/boot_id");if e!=nil{return "",e}
 id:=strings.TrimSpace(string(raw))
 if !bootPattern.MatchString(id){return "",fmt.Errorf("invalid kernel boot ID")}
 return id,nil
}
func (r Record) Validate()error{
 if r.Schema!=Schema||!bootPattern.MatchString(r.BootID)||!digestPattern.MatchString(r.IntentFingerprint)||r.CommittedUnix<=0||
 r.LastSampleUnix<0||r.LastSampleUnix>r.CommittedUnix||strings.TrimSpace(r.Profile)==""||r.Projection.ApplyEnabled{return fmt.Errorf("invalid committed state header")}
 if err:=r.Kernel.Ledger.Validate();err!=nil{return err}
 rebuilt,err:=kernelrules.Build(r.Projection,r.Kernel.Ledger)
 if err!=nil{return err}
 // Build produces sorted ledgers. State must be stored canonically.
 if !sameRules(rebuilt.IPv4,r.Kernel.Ledger.IPv4)||!sameRules(rebuilt.IPv6,r.Kernel.Ledger.IPv6){return fmt.Errorf("projection/ledger mismatch")}
 byIP:=map[string]routing.Assignment{}
 for _,a:=range r.Kernel.Assignments{if _,ok:=byIP[a.IP];ok{return fmt.Errorf("duplicate assignment")};byIP[a.IP]=a}
 if len(byIP)!=len(r.Projection.IPv6Targets)||len(r.Decisions)!=len(byIP)||len(r.Projection.IPv4ExpectedEgress)!=len(byIP){return fmt.Errorf("assignment/decision coverage mismatch")}
 // Older preview records remain readable for diagnostics/recovery, but
 // explicit intent reconciliation must refuse to infer their original base.
 if r.ProfileFingerprint!=""&&!digestPattern.MatchString(r.ProfileFingerprint){return fmt.Errorf("invalid profile fingerprint")}
 if r.Preferred!=nil||r.ProfileFingerprint!=""{
  if len(r.Preferred)!=len(byIP)||r.ProfileFingerprint==""{return fmt.Errorf("incomplete intent metadata")}
  for ip,a:=range byIP{
   base:=r.Preferred[ip]
   if len(base)!=4||!strings.HasPrefix(base,"wgc")||base[3]<'1'||base[3]>'5'{return fmt.Errorf("invalid preferred path")}
   _,override:=r.Projection.IPv4Overrides[ip]
   if override!=(a.Destination!=base){return fmt.Errorf("preferred path and override disagree")}
  }
 }
 for ip,table:=range r.Projection.IPv4Overrides{
  a,ok:=byIP[ip];want:=a.Destination;if want=="wan"{want="main"}
  if !ok||table!=want{return fmt.Errorf("orphaned or inconsistent IPv4 override")}
 }
 for _,t:=range r.Projection.IPv6Targets{
  a,ok:=byIP[t.IPv4];if !ok||a.MAC!=t.MAC||a.Destination!=t.Destination{return fmt.Errorf("assignment differs from projection")}
  d,ok:=r.Decisions[t.IPv4];if !ok||d.PendingRuns<0||d.LastSwitchUnix<0||d.LastSwitchUnix>r.CommittedUnix{return fmt.Errorf("invalid decision state")}
 }
 if r.Idle&&(r.Kernel.Slot!=""||len(byIP)!=0||r.ProfileFingerprint==""||r.LastSampleUnix!=0){return fmt.Errorf("invalid idle record")}
 if r.Kernel.Slot==""{
  if len(byIP)!=0||len(r.Kernel.Chains)!=0||len(r.Kernel.Ledger.IPv4)+len(r.Kernel.Ledger.IPv6)!=0||len(r.Projection.IPv4ExpectedEgress)!=0{return fmt.Errorf("nonempty state without slot")}
 }else{
  p,e:=firewall.Build(r.Projection,r.Projection,r.LAN,r.Kernel.Slot)
  if e!=nil{return e}
  if !reflect.DeepEqual(p.Final,r.Kernel.Chains){return fmt.Errorf("chain ledger differs from canonical projection")}
 }
 return nil
}
func sameRules(a,b []kernelrules.Rule)bool{
 if len(a)!=len(b){return false};for i:=range a{if a[i]!=b[i]{return false}};return true
}
type Store struct{Path string}
func (s Store) Load(boot string)(*Record,error){
 if s.Path==""||!bootPattern.MatchString(boot){return nil,fmt.Errorf("invalid store/boot ID")}
 fi,e:=os.Lstat(s.Path);if errors.Is(e,os.ErrNotExist){return nil,nil};if e!=nil{return nil,e}
 if !fi.Mode().IsRegular()||fi.Mode().Perm()&0077!=0||fi.Size()>maxBytes{return nil,fmt.Errorf("invalid state file")}
 f,e:=os.Open(s.Path);if e!=nil{return nil,e};defer f.Close()
 d:=json.NewDecoder(io.LimitReader(f,maxBytes+1));d.DisallowUnknownFields()
 var r Record
 if e=d.Decode(&r);e!=nil{return nil,e}
 var extra any;if e=d.Decode(&extra);e!=io.EOF{return nil,fmt.Errorf("trailing state data")}
 if e=r.Validate();e!=nil{return nil,e}
 if r.BootID!=boot{return nil,ErrDifferentBoot}
 return &r,nil
}
func (s Store) Save(r Record,boot string)error{
 if s.Path==""||r.BootID!=boot{return fmt.Errorf("invalid store or boot mismatch")}
 r.Schema=Schema
 if e:=r.Validate();e!=nil{return e}
 // Refuse to overwrite unknown, corrupt or foreign-boot evidence.
 if _,e:=s.Load(boot);e!=nil{return e}
 dir:=filepath.Dir(s.Path)
 if e:=os.MkdirAll(dir,0700);e!=nil{return e}
 fi,e:=os.Lstat(dir);if e!=nil{return e}
 if !fi.IsDir()||fi.Mode().Perm()&0077!=0{return fmt.Errorf("runtime directory not private")}
 data,e:=json.MarshalIndent(r,"","  ");if e!=nil{return e}
 if len(data)>maxBytes{return fmt.Errorf("state exceeds limit")}
 f,e:=os.CreateTemp(dir,".committed-*");if e!=nil{return e}
 tmp:=f.Name();defer os.Remove(tmp);defer f.Close()
 if _,e=f.Write(append(data,'\n'));e!=nil{return e}
 if e=f.Sync();e!=nil{return e};if e=f.Close();e!=nil{return e}
 if e=os.Rename(tmp,s.Path);e!=nil{return e}
 parent,e:=os.Open(dir);if e!=nil{return e};defer parent.Close()
 return parent.Sync()
}

func Digest(r Record)(string,error){
 if err:=r.Validate();err!=nil{return "",err}
 raw,err:=json.Marshal(r);if err!=nil{return "",err}
 h:=sha256.Sum256(raw);return hex.EncodeToString(h[:]),nil
}
