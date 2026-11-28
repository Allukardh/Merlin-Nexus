package systemio

import (
 "context"
 "errors"
 "fmt"
 "os"
 "strings"
 "testing"
 "time"
)

func TestDiagnosticExactGrammar(t *testing.T){
 type call struct{name string;args []string}
 for _,c:=range []call{
  {"nvram",[]string{"get","dhcp_staticlist"}},
  {"wg",[]string{"show","interfaces"}},
  {"wg",[]string{"show","wgc5","latest-handshakes"}},
  {"cru",[]string{"l"}},
  {"iptables",[]string{"-t","filter","-S"}},
  {"ip6tables",[]string{"-t","filter","-S"}},
  {"ip6tables",[]string{"-t","mangle","-S"}},
  {"ip",[]string{"link","show"}},
  {"ip",[]string{"-4","rule","show"}},
  {"ip",[]string{"-6","rule","show"}},
  {"ip",[]string{"-4","route","show","table","main"}},
  {"ip",[]string{"-6","route","show","table","wgc1"}},
  {"ip",[]string{"-6","neigh","show","dev","br0"}},
  {"ip",[]string{"-4","route","get","1.1.1.1","from","192.0.2.10","iif","br0"}},
  {"ip",[]string{"-6","route","get","2606:4700:4700::1111","from","2001:db8::10","iif","br0","mark","0x100"}},
 }{if !diagnosticAllowed(c.name,c.args){t.Fatal("rejected legitimate read",c)}}
 for _,c:=range []call{
  {"ping",[]string{"-c","1","1.1.1.1"}},{"ping6",nil},{"sh",nil},{"service",nil},
  {"nvram",[]string{"get","private_key"}},{"nvram",[]string{"set","dhcp_staticlist=x"}},
  {"wg",[]string{"show","interfaces","private-key"}},{"wg",[]string{"show","wgc1","dump"}},
  {"wg",[]string{"show","wgc6","latest-handshakes"}},{"cru",[]string{"a","job"}},
  {"iptables",[]string{"-t","filter","-F"}},{"ip6tables",[]string{"-t","mangle","-S","extra"}},
  {"ip",[]string{"-batch","file"}},{"ip",[]string{"-4","rule","del","pref","9001"}},
  {"ip",[]string{"-4","route","flush","cache"}},{"ip",[]string{"link","set","br0","down"}},
  {"ip",[]string{"-4","rule","show","extra"}},{"ip",[]string{"-6","route","show","table","all"}},
  {"ip",[]string{"-6","neigh","show","dev","-batch"}},
  {"ip",[]string{"-4","route","get","example.com","from","192.0.2.10","iif","br0"}},
  {"ip",[]string{"-4","route","get","1.1.1.1","from","2001:db8::1","iif","br0"}},
  {"ip",[]string{"-6","route","get","2606:4700:4700::1111","from","2001:db8::10","iif","br0","mark","0x100000000"}},
  {"ip",[]string{"-6","route","get","2606:4700:4700::1111","from","2001:db8::10%br0","iif","br0","mark","0x0"}},
 }{
  if diagnosticAllowed(c.name,c.args){t.Fatal("unexpected admission",c)}
  if out,e:=(DiagnosticRunner{}).Run(context.Background(),c.name,c.args...);out!=""||!errors.Is(e,errDiagnosticRefused){t.Fatal(out,e)}
 }
}

// Subprocess fixtures invoke only this test executable, not firmware,
// shell, router commands or network. The helper exits directly.
func TestDiagnosticSubprocessHelper(t *testing.T){
 if len(os.Args)<2{return}
 switch os.Args[len(os.Args)-1]{
 case "diagnostic-success":fmt.Fprint(os.Stdout,"success");os.Exit(0)
 case "diagnostic-failure":fmt.Fprint(os.Stderr,"private-error");os.Exit(3)
 case "diagnostic-overflow":fmt.Fprint(os.Stdout,strings.Repeat("x",diagnosticOutputLimit+1));os.Exit(0)
 case "diagnostic-block":time.Sleep(10*time.Second);os.Exit(0)
 }
}
func TestDiagnosticSubprocessBounds(t *testing.T){
 path,e:=os.Executable();if e!=nil{t.Fatal(e)}
 run:=func(ctx context.Context,mode string)(string,error){return runDiagnosticCommand(ctx,path,"-test.run=^TestDiagnosticSubprocessHelper$","--",mode)}
 if out,e:=run(context.Background(),"diagnostic-success");e!=nil||out!="success"{t.Fatal(out,e)}
 if out,e:=run(context.Background(),"diagnostic-failure");out!=""||!errors.Is(e,errDiagnosticFailed){t.Fatal(out,e)}
 if out,e:=run(context.Background(),"diagnostic-overflow");out!=""||!errors.Is(e,errDiagnosticOutput){t.Fatal(len(out),e)}
 ctx,cancel:=context.WithTimeout(context.Background(),100*time.Millisecond);defer cancel()
 if out,e:=run(ctx,"diagnostic-block");out!=""||!errors.Is(e,context.DeadlineExceeded){t.Fatal(out,e)}
 ctx2,cancel2:=context.WithCancel(context.Background());cancel2()
 if out,e:=(DiagnosticRunner{}).Run(ctx2,"ip","-4","rule","show");out!=""||!errors.Is(e,context.Canceled){t.Fatal(out,e)}
}
