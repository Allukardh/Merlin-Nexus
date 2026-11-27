package schedule
import("testing";"math")
func TestEventFilter(t *testing.T){
 for _,v:=range []struct{hook,action,service string;want Reason}{
  {"firewall-start","","",Firewall},{"wgclient-start","","",Tunnel},{"wgclient-stop","","",Tunnel},{"services-start","","",Startup},
  {"service-event-end","restart","vpnrouting0",Director},{"service-event-end","start","vpnrouting5",Director},{"service-event-end","stop","vpndirector",Director},{"service-event-end","restart","wgc2",Tunnel},
  {"service-event-end","restart","vpnrouting6",0},{"service-event-end","restart","wgc2 extra",0},{"service-event-end","restart","dnsmasq",0},{"service-event-end","unexpected","wgc1",0},{"wan-start","","",0},
 }{if got:=ReasonFor(v.hook,v.action,v.service);got!=v.want{t.Fatalf("%+v got %d",v,got)}}
}
func TestBurstBoundAndGeneration(t *testing.T){
 p:=DefaultPolicy();var b Pending;var e error
 b,e=Merge(b,Firewall,100);if e!=nil{t.Fatal(e)}
 for n:=int64(101);n<=114;n++{b,e=Merge(b,Tunnel,n);if e!=nil{t.Fatal(e)};v,e:=Evaluate(p,b,n,99,99,false);if e!=nil||v.Reconcile{t.Fatalf("early %v %v",v,e)}}
 b,e=Merge(b,Director,115);if e!=nil{t.Fatal(e)}
 v,e:=Evaluate(p,b,115,99,99,false);if e!=nil||!v.Reconcile||v.Probe||v.EventReasons!=Firewall|Tunnel|Director{t.Fatalf("bounded %v %v",v,e)}
 b,e=Merge(b,Firewall,116);if e!=nil{t.Fatal(e)}
 keep,e:=Acknowledge(b,v.EventGeneration,116);if e!=nil||keep!=b{t.Fatal("concurrent event lost",e)}
 clean,e:=Acknowledge(b,b.Generation,116);if e!=nil||clean.Reasons!=0||clean.Generation!=b.Generation{t.Fatal("ack",e)}
 next,e:=Merge(clean,Startup,117);if e!=nil||next.Generation!=b.Generation+1{t.Fatal("generation reset",e)}
}
func TestCadenceAndRecoveryPriority(t *testing.T){
 p:=DefaultPolicy()
 for _,v:=range []struct{now,lastR,lastP int64;recovery,rec,probe bool}{
  {100,0,0,false,true,true},{159,100,100,false,false,false},{160,100,100,false,true,false},{400,399,100,false,true,true},{400,100,100,true,false,false},
 }{d,e:=Evaluate(p,Pending{},v.now,v.lastR,v.lastP,v.recovery);if e!=nil||d.Reconcile!=v.rec||d.Probe!=v.probe||d.Recovery!=v.recovery{t.Fatalf("%+v %+v %v",v,d,e)}}
 b,e:=Merge(Pending{},Firewall,100);if e!=nil{t.Fatal(e)}
 v,e:=Evaluate(p,b,101,99,99,false);if e!=nil||v.Reconcile{t.Fatal(v,e)}
 v,e=Evaluate(p,b,102,99,99,false);if e!=nil||!v.Reconcile||v.EventGeneration!=b.Generation{t.Fatal(v,e)}
 v,e=Evaluate(p,b,102,99,99,true);if e!=nil||!v.Recovery||v.EventGeneration!=0{t.Fatal(v,e)}
 if _,e=Evaluate(p,b,99,0,0,false);e==nil{t.Fatal("clock reversal accepted")}
 if _,e=Merge(Pending{Generation:math.MaxUint64},Firewall,100);e==nil{t.Fatal("overflow accepted")}
 if _,e=Acknowledge(b,b.Generation+1,100);e==nil{t.Fatal("future ack accepted")}
}
