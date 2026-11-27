package doctor
import(
 "errors"
 "os"
 "path/filepath"
 "testing"
)
type fakeFiles map[string]string
func(f fakeFiles)ReadFile(path string)([]byte,error){
 if v,ok:=f[path];ok{return []byte(v),nil};return nil,os.ErrNotExist
}
func TestLegacyHookReferencesWithoutMutation(t *testing.T){
 d:="/jffs/scripts"
 f:=fakeFiles{filepath.Join(d,"firewall-start"):"# BEGIN MWG6 Go\n",filepath.Join(d,"services-start"):"#!/bin/sh\n# Diversion\n"}
 issues:=LegacyHooks(f,d)
 if len(issues)!=1||issues[0]!="legacy hook reference: firewall-start"{t.Fatalf("%v",issues)}
}
type badFiles struct{}
func(badFiles)ReadFile(string)([]byte,error){return nil,errors.New("denied")}
func TestUnreadableHookNotAssumedAbsent(t *testing.T){
 if len(LegacyHooks(badFiles{},"/jffs/scripts"))!=len(hookNames){t.Fatal("unreadable hook treated as absent")}
}
