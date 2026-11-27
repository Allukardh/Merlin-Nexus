package cycle
import(
 "context"
 "errors"
 "path/filepath"
 "reflect"
 "testing"
 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelbackend"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
)
type gate struct{calls []string;fail bool}
func(g *gate)PreflightUnchanged(context.Context,routing.Transition)error{g.calls=append(g.calls,"preflight");return nil}
func(g *gate)Verify(context.Context,kernelbackend.State)error{g.calls=append(g.calls,"verify");if g.fail{return errors.New("drift")};return nil}
func(g *gate)Persist(context.Context,kernelbackend.State)error{g.calls=append(g.calls,"persist");return nil}
func TestStateOnlyVerifiesBeforePersistAndRefusesDrift(t *testing.T){
 p,_:=config.Adaptive("balanced")
 boot:="12345678-1234-1234-1234-123456789abc";lan:=firewall.LAN{Interface:"br0",Local4:[]string{"192.0.2.0/24"}}
 s,c:=sample(1000);first,e:=Prepare(p,boot,nil,s,c,lan,1000);if e!=nil{t.Fatal(e)}
 s,c=sample(1300);next,e:=Prepare(p,boot,first.After,s,c,lan,1300);if e!=nil{t.Fatal(e)}
 d:=filepath.Join(t.TempDir(),"runtime")
 ctl:=control.Controller{LockPath:filepath.Join(d,"lock"),Journal:control.Store{Path:filepath.Join(d,"journal")}}
 g:=&gate{}
 if e=commitStateOnly(context.Background(),ctl,g,next);e!=nil||!reflect.DeepEqual(g.calls,[]string{"preflight","verify","persist"}){t.Fatalf("%v %v",e,g.calls)}
 g=&gate{fail:true}
 if e=commitStateOnly(context.Background(),ctl,g,next);e==nil||!reflect.DeepEqual(g.calls,[]string{"preflight","verify"}){t.Fatalf("%v %v",e,g.calls)}
}
