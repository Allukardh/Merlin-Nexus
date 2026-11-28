package systemio

import "testing"

func TestR3ExactReadScope(t *testing.T) {
	for _, x := range []struct {
		name string
		args []string
		want bool
	}{
		{"ip", []string{"-6","rule","show"}, true},
		{"ip", []string{"-6","route","get","2001:4860:4860::8888","mark","0","oif","ppp0"}, true},
		{"ip", []string{"-6","route","get","2606:4700:4700::1111","mark","0x40000000","oif","wgc5"}, true},
		{"ip", []string{"-6","route","get","2606:4700:4700::1111","mark","0x40000000","oif","ppp0"}, false},
		{"ip", []string{"-6","route","get","2606:4700:4700::1111","mark","0","oif","wgc1"}, false},
		{"ip", []string{"-6","route","get","2606:4700:4700::1111","mark","0x40000000","oif","wgc6"}, false},
		{"ip", []string{"-6","route","get","::1","mark","0"}, false},
		{"ip", []string{"-6","route","get","2606:4700:4700::1111","mark","1"}, false},
		{"ip", []string{"-6","rule","add","pref","10000"}, false},
		{"wg", []string{"show","all","fwmark"}, true},
		{"wg", []string{"show","all","dump"}, false},
		{"ip6tables", []string{"-t","mangle","-S"}, true},
		{"ip6tables", []string{"-t","mangle","-F"}, false},
		{"ping6", []string{"2606:4700:4700::1111"}, false},
	} {
		if r3Allowed(x.name,x.args)!=x.want {t.Fatalf("%+v",x)}
	}
}
