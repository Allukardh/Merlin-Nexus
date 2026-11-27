package control
import("strings";"testing")
func TestRecoveryIdentity(t *testing.T){
 id:=RecoveryIdentity{BootID:"12345678-1234-1234-1234-123456789abc",BeforeAbsent:true,AfterDigest:strings.Repeat("a",64)}
 if e:=id.Validate();e!=nil{t.Fatal(e)}
 id.BeforeDigest=strings.Repeat("b",64);if id.Validate()==nil{t.Fatal("absent state has digest")}
 id.BeforeAbsent=false;if e:=id.Validate();e!=nil{t.Fatal(e)}
 id.BootID="other";if id.Validate()==nil{t.Fatal("invalid boot")}
}
