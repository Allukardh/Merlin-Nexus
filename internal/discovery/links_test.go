package discovery
import("reflect";"testing")
func TestKernelLinkInventory(t *testing.T){
 raw:="1: lo: <LOOPBACK,UP> mtu 65536\n    link/loopback 00:00:00:00:00:00\n2: br0: <UP> mtu 1500\n3: eth0@if4: <UP> mtu 1500\n4: wgc1: <UP> mtu 1420"
 v,e:=parseLinks(raw)
 if e!=nil||!reflect.DeepEqual(v,[]string{"br0","eth0","lo","wgc1"}){t.Fatalf("%v %v",v,e)}
 for _,bad:=range []string{"","warning: partial output",raw+"\n5: wgc1: <UP> mtu 1420","1: lo: <UP> mtu 1500"}{if _,e=parseLinks(bad);e==nil{t.Fatalf("accepted %q",bad)}}
}
