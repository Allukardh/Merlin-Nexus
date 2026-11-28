package runtime

import (
 "os"
 "path/filepath"
 "syscall"
 "testing"
)

func TestStoreLocalReadRefusesUnsafeFiles(t *testing.T){
 dir:=t.TempDir()
 if e:=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
 s:=Store{Path:filepath.Join(dir,"committed.json")}
 if r,e:=s.Load(boot);r!=nil||e!=nil{t.Fatal(r,e)}
 if e:=s.Save(record(t),boot);e!=nil{t.Fatal(e)}
 if r,e:=s.Load(boot);r==nil||e!=nil{t.Fatal(r,e)}
 if e:=os.Chmod(s.Path,0644);e!=nil{t.Fatal(e)}
 if r,e:=s.Load(boot);r!=nil||e==nil{t.Fatal(r,e)}
 if e:=os.Chmod(s.Path,0600);e!=nil{t.Fatal(e)}
 original:=s.Path+".original"
 if e:=os.Rename(s.Path,original);e!=nil{t.Fatal(e)}
 if e:=os.Symlink(original,s.Path);e!=nil{t.Fatal(e)}
 if r,e:=s.Load(boot);r!=nil||e==nil{t.Fatal(r,e)}
 if e:=os.Remove(s.Path);e!=nil{t.Fatal(e)}
 if e:=syscall.Mkfifo(s.Path,0600);e!=nil{t.Fatal(e)}
 if r,e:=s.Load(boot);r!=nil||e==nil{t.Fatal(r,e)}
 if e:=os.Remove(s.Path);e!=nil{t.Fatal(e)}
 if e:=os.WriteFile(s.Path,nil,0600);e!=nil{t.Fatal(e)}
 if e:=os.Truncate(s.Path,maxBytes+1);e!=nil{t.Fatal(e)}
 if r,e:=s.Load(boot);r!=nil||e==nil{t.Fatal(r,e)}
 if r,e:=(Store{Path:original}).Load(boot);r==nil||e!=nil{t.Fatal(r,e)}
}
