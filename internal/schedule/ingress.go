package schedule
import(
 "context"
 "errors"
 "fmt"
 "time"

 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
)
// Ingress persists a recognized notification; it never launches a
// worker or invokes a kernel command. Only explicit lock contention
// can be retried, because a different storage error may be ambiguous.
type Ingress struct{
 Mailbox MailboxStore
 BootID func()(string,error)
 Clock func()int64
}
type IngressResult struct{
 Status string `json:"status"`
 Attempts int `json:"attempts"`
 Generation uint64 `json:"generation,omitempty"`
}
func(g Ingress)Receive(ctx context.Context,hook,action,service string)(IngressResult,error){
 reason:=ReasonFor(hook,action,service)
 out:=IngressResult{Status:"ignored"}
 if reason==0{return out,nil}
 out.Status="not_confirmed"
 if g.BootID==nil||g.Clock==nil{return out,fmt.Errorf("event ingress adapters required")}
 if e:=ctx.Err();e!=nil{return out,e}
 boot,e:=g.BootID();if e!=nil{return out,e}
 for i:=0;i<4;i++{
  if e=ctx.Err();e!=nil{return out,e}
  b,e:=g.BootID();if e!=nil{return out,e};if b!=boot{return out,ErrDifferentBoot}
  out.Attempts++
  m,e:=g.Mailbox.Enqueue(boot,reason,g.Clock())
  if e==nil{out.Status="queued";out.Generation=m.Pending.Generation;return out,nil}
  if !errors.Is(e,runlock.ErrBusy){return out,e}
  if i==3{out.Status="busy";return out,e}
  // Wait outside all locks; at most 175 ms of intentional retry delay.
  timer:=time.NewTimer(25*time.Millisecond*time.Duration(1<<i))
  select{case <-ctx.Done():timer.Stop();return out,ctx.Err();case <-timer.C:}
 }
 return out,fmt.Errorf("unreachable event retry state")
}
