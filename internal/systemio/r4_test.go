package systemio

import("context";"testing")
func TestR4NativeScope(t *testing.T){
 for _,v:=range []struct{name string;args []string;want bool}{
 {"cat",[]string{"/proc/sys/kernel/random/boot_id"},true},
 {"cat",[]string{"/etc/shadow"},false},
 {"ip",[]string{"-6","addr","show","dev","wgc5"},true},
 {"ip",[]string{"-6","addr","show","dev","br0"},false},
 {"ip",[]string{"-6","route","show","table","wgc1"},true},
 {"ip",[]string{"-4","route","show","table","wgc1"},false},
 {"ip",[]string{"-6","rule","show"},true},
 {"ip",[]string{"-6","rule","add"},false},
 {"ip",[]string{"-6","route","get","::1"},false},
 {"wg",[]string{"show","wgc1","public-key"},true},
 {"wg",[]string{"show","wgc5","peers"},true},
 {"wg",[]string{"show","wgc5","allowed-ips"},true},
 {"wg",[]string{"show","wgc5","endpoints"},true},
 {"wg",[]string{"show","all","fwmark"},true},
 {"wg",[]string{"show","all","dump"},false},
 {"wg",[]string{"show","wgc1","private-key"},false},
 {"wg",[]string{"show","wgc1","preshared-keys"},false},
 {"ip6tables",[]string{"-t","raw","-S"},true},
 {"iptables",[]string{"-t","mangle","-S"},true},
 {"ip6tables",[]string{"-t","mangle","-F"},false},
 {"ping6",[]string{"::1"},false},
 }{if r4Allowed(v.name,v.args)!=v.want{t.Fatalf("%+v",v)};if !v.want{if _,e:=(R4Runner{}).Run(context.Background(),v.name,v.args...);e!=errDiagnosticRefused{t.Fatalf("unexpected refusal: %v",e)}}}
}
