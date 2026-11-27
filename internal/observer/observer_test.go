package observer
import(
 "context"
 "errors"
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/kernelbackend"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)
const boot="12345678-1234-1234-1234-123456789abc"
type files struct{id string}
func(f files)ReadFile(p string)([]byte,error){if p=="/proc/sys/kernel/random/boot_id"{return []byte(f.id+"\n"),nil};return nil,os.ErrNotExist}
func TestPersistOnlyKnownStateAndCorrectBoot(t *testing.T){
 b:=runtime.Record{Schema:runtime.Schema,BootID:boot,IntentFingerprint:strings.Repeat("a",64),CommittedUnix:100,Profile:"balanced"}
 o:=Observer{Before:b,After:b,Files:files{boot},Store:runtime.Store{Path:filepath.Join(t.TempDir(),"private","committed.json")}}
 if e:=o.Persist(context.Background(),kernelbackend.State{Slot:"unknown"});e==nil{t.Fatal("unrecognized state")}
 if e:=o.Persist(context.Background(),b.Kernel);e!=nil{t.Fatal(e)}
 got,e:=o.Store.Load(boot);if e!=nil||got==nil||got.CommittedUnix!=100{t.Fatalf("%+v %v",got,e)}
 o.Files=files{"abcdef12-1234-1234-1234-123456789abc"}
 if e=o.Persist(context.Background(),b.Kernel);!errors.Is(e,runtime.ErrDifferentBoot){t.Fatalf("foreign boot: %v",e)}
}
