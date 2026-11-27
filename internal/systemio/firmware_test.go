package systemio
import "testing"
func TestPreviewIPCommandGrammar(t *testing.T){
 for _,a:=range [][]string{{"-4","rule","show"},{"-6","route","get","2606:4700:4700::1111"},{"-6","neigh","show","dev","br0"}}{if !readOnlyIP(a){t.Fatalf("rejected %v",a)}}
 for _,a:=range [][]string{{"-4","rule","del","pref","9001"},{"route","flush","cache"},{"link","set","br0","down"},{"-batch","file"}}{if readOnlyIP(a){t.Fatalf("accepted %v",a)}}
}
