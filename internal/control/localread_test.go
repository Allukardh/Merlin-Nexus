package control

import (
 "os"
 "path/filepath"
 "syscall"
 "testing"
)

func TestJournalLocalReadRefusesUnsafeFiles(t *testing.T){
 dir:=t.TempDir()
 s:=Store{Path:filepath.Join(dir,"transaction.json")}
 if r,e:=s.Load();r!=nil||e!=nil{t.Fatal(r,e)}
 if e:=os.Symlink(filepath.Join(dir,"missing"),s.Path);e!=nil{t.Fatal(e)}
 if r,e:=s.Load();r!=nil||e==nil{t.Fatal("dangling link treated as absent",r,e)}
 if e:=os.Remove(s.Path);e!=nil{t.Fatal(e)}
 if e:=syscall.Mkfifo(s.Path,0600);e!=nil{t.Fatal(e)}
 if r,e:=s.Load();r!=nil||e==nil{t.Fatal(r,e)}
 if e:=os.Remove(s.Path);e!=nil{t.Fatal(e)}
 if e:=os.WriteFile(s.Path,[]byte("{}"),0644);e!=nil{t.Fatal(e)}
 if e:=os.Chmod(s.Path,0644);e!=nil{t.Fatal(e)}
 if r,e:=s.Load();r!=nil||e==nil{t.Fatal(r,e)}
 if e:=os.Chmod(s.Path,0600);e!=nil{t.Fatal(e)}
 if e:=os.Truncate(s.Path,maxJournalBytes+1);e!=nil{t.Fatal(e)}
 if r,e:=s.Load();r!=nil||e==nil{t.Fatal(r,e)}
}
