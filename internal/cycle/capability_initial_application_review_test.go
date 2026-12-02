package cycle

import (
 "bytes"
 "context"
 "os"
 "reflect"
 "strings"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
)

// Review the real interrupted fixture without changing journal, kernel or
// ownership. The original forward entry must continue to refuse it.
func assertInitialInterruptedReview(t *testing.T,g MetadataGate,c control.Controller,p config.AdaptiveProfile,f *capabilityNativeFake,expected,kind,name string,present bool){
 t.Helper()
 before,err:=os.ReadFile(c.Journal.Path);if err!=nil{t.Fatal(err)}
 raw:=f.raw
 ctx:=context.Background()
 v,err:=g.inspectInitialApplicationReviewLocked(ctx,c,p,expected)
 if err!=nil||v.JournalFingerprint!=expected||v.Scope.captureDigest==([32]byte{})||v.Kernel.InitialEffect!=(initialInterruptedEffect{Kind:kind,Name:name,Present:present}){t.Fatal(v,err)}
 if _,err=g.inspectInitialCapabilityPreparationLocked(ctx,c,p,expected);err==nil{t.Fatal("ordinary forward audit adopted interrupted effect")}
 after,err:=os.ReadFile(c.Journal.Path);if err!=nil||!bytes.Equal(before,after)||raw!=f.raw{t.Fatal("review mutated state",err)}
 if _,err=os.Lstat(g.Store.Path);!os.IsNotExist(err){t.Fatal("committed entry appeared")}
 for _,fault:=range []string{"guard","foreign","extra_rule","wrong_digest","state"}{
  t.Run("review_"+fault,func(t *testing.T){
   saved:=f.raw;defer func(){f.raw=saved}()
   d:=expected
   switch fault{
   case "guard":f.raw[3]=strings.Replace(f.raw[3],"-A FORWARD -j NX6TX\n","",1)
   case "foreign":f.raw[2]+="-N NXFOREIGN\n"
   case "extra_rule":f.raw[1]+="12106: from all fwmark 0x60000/0xf0000 lookup main\n"
   case "wrong_digest":d="wrong"
   case "state":
    if err:=os.WriteFile(g.Store.Path,[]byte("null"),0600);err!=nil{t.Fatal(err)}
    defer os.Remove(g.Store.Path)
   }
   got,err:=g.inspectInitialApplicationReviewLocked(ctx,c,p,d)
   if err==nil||!reflect.DeepEqual(got,initialApplicationReview{}){t.Fatal("unsafe review",got,err)}
  })
 }
}
