package schedule

import(
 "errors"
 "os"
 "path/filepath"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
)
const boot="12345678-1234-1234-1234-123456789abc"
const otherBoot="22345678-1234-1234-1234-123456789abc"
func fixture(t *testing.T)MailboxStore{
 t.Helper();dir:=filepath.Join(t.TempDir(),"private")
 return MailboxStore{Path:filepath.Join(dir,"events.json"),LockPath:filepath.Join(dir,"locks","events.lock")}
}
func TestMailboxGenerationSurvivesWork(t *testing.T){
 s:=fixture(t)
 m,e:=s.Load(boot,100);if e!=nil||m.Pending.Generation!=0{t.Fatal(m,e)}
 if _,e=os.Stat(s.Path);!errors.Is(e,os.ErrNotExist){t.Fatal("read wrote file")}
 m,e=s.Enqueue(boot,Firewall,100);if e!=nil{t.Fatal(e)}
 v,e:=Evaluate(DefaultPolicy(),m.Pending,102,99,99,false);if e!=nil||!v.Reconcile{t.Fatal(v,e)}
 m,e=s.Enqueue(boot,Tunnel,103);if e!=nil{t.Fatal(e)}
 m,e=s.Complete(boot,Completion{Reconciled:true,EventGeneration:v.EventGeneration},104)
 if e!=nil||m.Pending.Reasons!=Firewall|Tunnel||m.LastReconcileUnix!=104{t.Fatal(m,e)}
 m,e=s.Complete(boot,Completion{Probed:true},105)
 if e!=nil||m.Pending.Reasons==0||m.LastProbeUnix!=105{t.Fatal(m,e)}
 if _,e=s.Complete(boot,Completion{EventGeneration:m.Pending.Generation},106);e==nil{t.Fatal("unverified acknowledgement accepted")}
 m,e=s.Complete(boot,Completion{Reconciled:true,EventGeneration:m.Pending.Generation},106)
 if e!=nil||m.Pending.Reasons!=0||m.Pending.Generation!=2{t.Fatal(m,e)}
 got,e:=s.Load(boot,106);if e!=nil||got!=m{t.Fatal(got,e)}
 fi,e:=os.Stat(s.Path);if e!=nil||fi.Mode().Perm()!=0600{t.Fatal("file mode",e)}
}
func TestMailboxRefusesBusyForeignCorruptAndClock(t *testing.T){
 s:=fixture(t);m,e:=s.Enqueue(boot,Firewall,100);if e!=nil{t.Fatal(e)}
 l,e:=runlock.Acquire(s.LockPath);if e!=nil{t.Fatal(e)}
 if _,e=s.Enqueue(boot,Tunnel,101);!errors.Is(e,runlock.ErrBusy){t.Fatal("busy enqueue",e)}
 if e=l.Release();e!=nil{t.Fatal(e)}
 if _,e=s.Enqueue(otherBoot,Tunnel,101);!errors.Is(e,ErrDifferentBoot){t.Fatal("foreign boot",e)}
 if _,e=s.Enqueue(boot,Tunnel,99);e==nil{t.Fatal("clock reversal accepted")}
 got,e:=s.Load(boot,101);if e!=nil||got!=m{t.Fatal("refusal changed state",got,e)}
 bad:=[]byte("{\"schema\":1}")
 if e=os.WriteFile(s.Path,bad,0600);e!=nil{t.Fatal(e)}
 if _,e=s.Enqueue(boot,Tunnel,101);e==nil{t.Fatal("corrupt mailbox overwritten")}
 raw,e:=os.ReadFile(s.Path);if e!=nil||string(raw)!=string(bad){t.Fatal("corrupt evidence changed",e)}
}
func TestMailboxUnknownEventNoWrite(t *testing.T){
 s:=fixture(t)
 if _,e:=s.Enqueue(boot,ReasonFor("service-event-end","restart","dnsmasq"),100);e!=nil{t.Fatal(e)}
 if _,e:=os.Stat(s.Path);!errors.Is(e,os.ErrNotExist){t.Fatal("ignored event wrote file")}
}
