package schedule

import(
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "regexp"

 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
)
const(
 MailboxSchema=1
 DefaultMailbox="/tmp/nexus/events.json"
 DefaultMailboxLock="/tmp/nexus/locks/events.lock"
 maxMailboxBytes=4096
)
var ErrDifferentBoot=errors.New("scheduler mailbox belongs to a different boot")
var bootPattern=regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
type Mailbox struct{
 Schema int `json:"schema"`
 BootID string `json:"boot_id"`
 Pending Pending `json:"pending"`
 LastReconcileUnix int64 `json:"last_reconcile_unix"`
 LastProbeUnix int64 `json:"last_probe_unix"`
}
func(m Mailbox)Validate(boot string,now int64)error{
 if m.Schema!=MailboxSchema||!bootPattern.MatchString(m.BootID)||!bootPattern.MatchString(boot){return fmt.Errorf("invalid scheduler mailbox identity")}
 if m.BootID!=boot{return ErrDifferentBoot}
 if m.LastReconcileUnix<0||m.LastProbeUnix<0||m.LastReconcileUnix>now||m.LastProbeUnix>now{return fmt.Errorf("invalid scheduler cadence timestamps")}
 return m.Pending.validate(now)
}
type MailboxStore struct{Path,LockPath string}
func DefaultStore()MailboxStore{return MailboxStore{DefaultMailbox,DefaultMailboxLock}}
// Load is a coherent single-file observation, not a worker lease.
// Missing file is distinct from malformed, unknown or foreign-boot state.
func(s MailboxStore)Load(boot string,now int64)(Mailbox,error){
 m:=Mailbox{Schema:MailboxSchema,BootID:boot}
 if s.Path==""{return m,fmt.Errorf("mailbox path required")}
 if e:=m.Validate(boot,now);e!=nil{return m,e}
 fi,e:=os.Lstat(s.Path);if errors.Is(e,os.ErrNotExist){return m,nil};if e!=nil{return m,e}
 if !fi.Mode().IsRegular()||fi.Mode().Perm()&0077!=0||fi.Size()>maxMailboxBytes{return m,fmt.Errorf("invalid mailbox file")}
 f,e:=os.Open(s.Path);if e!=nil{return m,e};defer f.Close()
 d:=json.NewDecoder(io.LimitReader(f,maxMailboxBytes+1));d.DisallowUnknownFields()
 // Decode into a zero value: missing schema or boot cannot be inherited.
 var got Mailbox
 if e=d.Decode(&got);e!=nil{return m,e}
 var extra any;if e=d.Decode(&extra);e!=io.EOF{return m,fmt.Errorf("trailing mailbox data")}
 if e=got.Validate(boot,now);e!=nil{return m,e}
 return got,nil
}
func(s MailboxStore)save(m Mailbox,boot string,now int64)error{
 if e:=m.Validate(boot,now);e!=nil{return e}
 dir:=filepath.Dir(s.Path)
 if e:=os.MkdirAll(dir,0700);e!=nil{return e}
 fi,e:=os.Lstat(dir);if e!=nil{return e}
 if !fi.IsDir()||fi.Mode().Perm()&0077!=0{return fmt.Errorf("mailbox directory not private")}
 data,e:=json.Marshal(m);if e!=nil{return e};if len(data)>maxMailboxBytes{return fmt.Errorf("mailbox exceeds limit")}
 f,e:=os.CreateTemp(dir,".events-*");if e!=nil{return e}
 tmp:=f.Name();defer os.Remove(tmp);defer f.Close()
 if _,e=f.Write(append(data,'\n'));e!=nil{return e}
 if e=f.Sync();e!=nil{return e};if e=f.Close();e!=nil{return e}
 if e=os.Rename(tmp,s.Path);e!=nil{return e}
 d,e:=os.Open(dir);if e!=nil{return e};defer d.Close()
 return d.Sync()
}
// update holds only the mailbox lock. The caller must handle ErrBusy by
// retrying the event or completion; never silently claim it was stored.
// No kernel operations, probes, waits or worker control lock here.
func(s MailboxStore)update(boot string,now int64,fn func(Mailbox)(Mailbox,error))(out Mailbox,err error){
 if s.Path==""||s.LockPath==""||filepath.Clean(s.Path)==filepath.Clean(s.LockPath)||filepath.Clean(s.LockPath)==runlock.DefaultPath{return out,fmt.Errorf("invalid mailbox paths")}
 // Check parent before flock writes metadata. This is a private runtime
 // directory contract, not protection against a hostile root writer.
 dir:=filepath.Dir(s.LockPath)
 if e:=os.MkdirAll(dir,0700);e!=nil{return out,e}
 fi,e:=os.Lstat(dir);if e!=nil{return out,e}
 if !fi.IsDir()||fi.Mode().Perm()&0077!=0{return out,fmt.Errorf("mailbox lock directory not private")}
 if fi,e=os.Lstat(s.LockPath);e==nil&&(!fi.Mode().IsRegular()||fi.Mode().Perm()&0077!=0){return out,fmt.Errorf("invalid mailbox lock file")}else if e!=nil&&!errors.Is(e,os.ErrNotExist){return out,e}
 lock,e:=runlock.Acquire(s.LockPath);if e!=nil{return out,e}
 defer func(){err=errors.Join(err,lock.Release())}()
 prior,e:=s.Load(boot,now);if e!=nil{return out,e}
 out,e=fn(prior);if e!=nil{return out,e}
 if out==prior{return out,nil}
 return out,s.save(out,boot,now)
}
func(s MailboxStore)Enqueue(boot string,r Reason,now int64)(Mailbox,error){
 if r==0{return s.Load(boot,now)}
 return s.update(boot,now,func(m Mailbox)(Mailbox,error){
  p,e:=Merge(m.Pending,r,now);if e!=nil{return m,e}
  m.Pending=p;return m,nil
 })
}
type Completion struct{
 Reconciled bool
 Probed bool
 EventGeneration uint64
}
// Complete records only actual successful work reported by the future
// serialized worker. A successful probe alone never acknowledges an
// event. An event arriving during work survives the old generation.
func(s MailboxStore)Complete(boot string,c Completion,now int64)(Mailbox,error){
 if c.EventGeneration!=0&&!c.Reconciled{return Mailbox{},fmt.Errorf("event acknowledgement requires successful reconcile")}
 return s.update(boot,now,func(m Mailbox)(Mailbox,error){
  if c.EventGeneration!=0{
   p,e:=Acknowledge(m.Pending,c.EventGeneration,now);if e!=nil{return m,e}
   m.Pending=p
  }
  if c.Reconciled{m.LastReconcileUnix=now}
  if c.Probed{m.LastProbeUnix=now}
  return m,nil
 })
}
