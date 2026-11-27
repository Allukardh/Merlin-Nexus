package health

import(
 "testing"
 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/decision"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
)
func TestFreshnessRejectsReplayIntentAndChangedRoute(t *testing.T){
 p,e:=config.Adaptive("balanced");if e!=nil{t.Fatal(e)}
 wan:=discovery.Routes{Interface:"ppp0",ReadOK:true,Coverage:true,Raw:"default dev ppp0"}
 a:=discovery.Snapshot{ObservedAt:100,ObservationComplete:true,IntentFingerprint:"fixture",WAN4:wan,WAN6:wan}
 b:=a;b.ObservedAt=130
 f:=routing.Family{Health:decision.Up,AvgMS:20,Jitter:2}
 s:=Sample{Snapshot:a,Result:Result{StartedAt:101,FinishedAt:120,IntentFingerprint:"fixture",Measurements:[]routing.Measurement{{Name:"wan",IPv4:f,IPv6:f}}}}
 if _,e=FreshRanking(p,s,b,130,0,300,[]string{"wan"});e!=nil{t.Fatal(e)}
 if _,e=FreshRanking(p,s,b,130,120,300,[]string{"wan"});e==nil{t.Fatal("reused sample")}
 b.IntentFingerprint="changed"
 if _,e=FreshRanking(p,s,b,130,0,300,[]string{"wan"});e==nil{t.Fatal("changed intent")}
 b=a;b.ObservedAt=130;b.WAN6.Raw="default via fe80::2 dev ppp0"
 if _,e=FreshRanking(p,s,b,130,0,300,[]string{"wan"});e==nil{t.Fatal("changed destination route")}
 b=a;b.ObservedAt=500
 if _,e=FreshRanking(p,s,b,500,0,300,[]string{"wan"});e==nil{t.Fatal("expired sample")}
}
