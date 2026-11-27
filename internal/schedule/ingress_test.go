package schedule
import("context";"errors";"os";"testing";"time";"github.com/Allukardh/Merlin-Nexus/internal/runlock")
func TestIngressIgnoredAndRecognized(t *testing.T){
 s:=fixture(t);calls:=0;g:=Ingress{Mailbox:s,BootID:func()(string,error){calls++;return boot,nil},Clock:func()int64{return 100}}
 v,e:=g.Receive(context.Background(),"service-event-end","restart","dnsmasq");if e!=nil||v.Status!="ignored"||calls!=0{t.Fatal(v,e)}
 if _,e=os.Stat(s.Path);!errors.Is(e,os.ErrNotExist){t.Fatal("ignored event wrote",e)}
 v,e=g.Receive(context.Background(),"service-event-end","restart","wgc1");if e!=nil||v.Status!="queued"||v.Attempts!=1||v.Generation!=1{t.Fatal(v,e)}
 m,e:=s.Load(boot,100);if e!=nil||m.Pending.Reasons!=Tunnel{t.Fatal(m,e)}
}
func TestIngressBoundedBusyAndCorruptRefusal(t *testing.T){
 s:=fixture(t);g:=Ingress{Mailbox:s,BootID:func()(string,error){return boot,nil},Clock:func()int64{return 100}}
 l,e:=runlock.Acquire(s.LockPath);if e!=nil{t.Fatal(e)}
 v,e:=g.Receive(context.Background(),"firewall-start","","");if !errors.Is(e,runlock.ErrBusy)||v.Attempts!=4||v.Status!="busy"{t.Fatal(v,e)}
 ctx,cancel:=context.WithTimeout(context.Background(),5*time.Millisecond);defer cancel()
 v,e=g.Receive(ctx,"firewall-start","","");if !errors.Is(e,context.DeadlineExceeded)||v.Status=="queued"||v.Attempts>1{t.Fatal(v,e)}
 if e=l.Release();e!=nil{t.Fatal(e)}
 if _,e=os.Stat(s.Path);!errors.Is(e,os.ErrNotExist){t.Fatal("busy event wrote",e)}
 if e=os.WriteFile(s.Path,[]byte("bad"),0600);e!=nil{t.Fatal(e)}
 v,e=g.Receive(context.Background(),"firewall-start","","");if e==nil||v.Attempts!=1||v.Status=="queued"{t.Fatal(v,e)}
}
func TestIngressBootChangeDuringRetry(t *testing.T){
 s:=fixture(t);calls:=0;g:=Ingress{Mailbox:s,BootID:func()(string,error){calls++;if calls>2{return otherBoot,nil};return boot,nil},Clock:func()int64{return 100}}
 l,e:=runlock.Acquire(s.LockPath);if e!=nil{t.Fatal(e)};defer l.Release()
 v,e:=g.Receive(context.Background(),"services-start","","");if !errors.Is(e,ErrDifferentBoot)||v.Attempts!=1||v.Status=="queued"{t.Fatal(v,e)}
}
