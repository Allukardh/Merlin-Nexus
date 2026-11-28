package systemio
import "testing"
func TestR2ExactAllowlist(t *testing.T){
    for _,x:=range []struct{name string; a []string; want bool}{
        {"ip",[]string{"-6","rule","show"},true},
        {"ip",[]string{"-6","route","get","2606:4700:4700::1111","mark","0x40000000","oif","wgc1"},true},
        {"ip",[]string{"-6","rule","add","pref","10000"},false},
        {"ip",[]string{"-6","route","get","2606:4700:4700::1111","mark","0x40000000","oif","wgc2"},false},
        {"ip",[]string{"-6","route","get","2001:4860:4860::8888","mark","0x40000000"},false},
        {"ip6tables",[]string{"-t","mangle","-S"},true},
        {"ip6tables",[]string{"-t","mangle","-F"},false},
        {"wg",[]string{"show","all","fwmark"},true},
        {"wg",[]string{"show","all","dump"},false},
        {"ping6",[]string{"2606:4700:4700::1111"},false},
    } {if r2Allowed(x.name,x.a)!=x.want{t.Fatalf("%+v",x)}}
}
