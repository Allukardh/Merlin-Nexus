package systemio

import (
 "bytes"
 "errors"
 "os"
 "path/filepath"
 "syscall"
 "testing"
)

func TestStableLocalReadBoundsAndShape(t *testing.T){
 dir:=t.TempDir()
 path:=filepath.Join(dir,"private-file")
 raw:=[]byte("example")
 if e:=os.WriteFile(path,raw,0600);e!=nil{t.Fatal(e)}
 for _,private:=range []bool{true,false}{
  got,e:=ReadStableRegular(path,int64(len(raw)),private,false)
  if e!=nil||!bytes.Equal(got,raw){t.Fatal(got,e)}
 }
 if got,e:=ReadStableRegular(path,int64(len(raw)-1),true,false);got!=nil||!errors.Is(e,errLocalReadLimit){t.Fatal(got,e)}
 if e:=os.Chmod(path,0644);e!=nil{t.Fatal(e)}
 if got,e:=ReadStableRegular(path,32,true,false);got!=nil||e==nil{t.Fatal(got,e)}
 if got,e:=ReadStableRegular(path,32,false,false);e!=nil||!bytes.Equal(got,raw){t.Fatal(got,e)}
 link:=filepath.Join(dir,"link")
 if e:=os.Symlink(path,link);e!=nil{t.Fatal(e)}
 dangling:=filepath.Join(dir,"dangling")
 if e:=os.Symlink(filepath.Join(dir,"missing-target"),dangling);e!=nil{t.Fatal(e)}
 fifo:=filepath.Join(dir,"fifo")
 if e:=syscall.Mkfifo(fifo,0600);e!=nil{t.Fatal(e)}
 for _,p:=range []string{link,dangling,fifo,dir}{
  if got,e:=ReadStableRegular(p,32,false,false);got!=nil||e==nil||errors.Is(e,os.ErrNotExist){t.Fatal(p,got,e)}
 }
 if got,e:=ReadStableRegular(filepath.Join(dir,"absent"),32,false,false);got!=nil||!errors.Is(e,os.ErrNotExist){t.Fatal(got,e)}
 for _,limit:=range []int64{-1,0,64<<20+1}{
  if got,e:=ReadStableRegular(path,limit,false,false);got!=nil||e==nil{t.Fatal(got,e)}
 }
 empty:=filepath.Join(dir,"empty")
 if e:=os.WriteFile(empty,nil,0600);e!=nil{t.Fatal(e)}
 if got,e:=ReadStableRegular(empty,32,true,false);e!=nil||len(got)!=0{t.Fatal(got,e)}
 saved,e:=os.ReadFile(path);if e!=nil||!bytes.Equal(saved,raw){t.Fatal(saved,e)}
 info,e:=os.Stat(path);if e!=nil||info.Mode().Perm()!=0644{t.Fatal(info,e)}
}

func TestStableLocalReadProcBootID(t *testing.T){
 // Passive read of the CI kernel only; no firmware commands or writes.
 path:="/proc/sys/kernel/random/boot_id"
 info,e:=os.Lstat(path);if errors.Is(e,os.ErrNotExist){t.Skip("proc boot ID unavailable")};if e!=nil{t.Fatal(e)}
 got,e:=ReadStableRegular(path,256,false,true)
 if e!=nil||len(bytes.TrimSpace(got))!=36{t.Fatal("proc read failed",e)}
 if info.Size()==0{
  if got,e:=ReadStableRegular(path,256,false,false);got!=nil||e==nil{t.Fatal("ordinary size check unexpectedly accepted pseudo-file",e)}
 }
 if got,e:=ReadStableRegular(path,1,false,true);got!=nil||!errors.Is(e,errLocalReadLimit){t.Fatal(got,e)}
}
