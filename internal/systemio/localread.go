package systemio

import (
 "errors"
 "io"
 "os"
 "syscall"
)

var errLocalRead=errors.New("bounded local file read refused or changed")
var errLocalReadLimit=errors.New("local file exceeds read limit")

// ReadStableRegular reads only a bounded regular file and never follows
// the final symlink. An explicit initial absence is the only missing
// result. A disappearance or replacement after Lstat is an error, not
// evidence that policy/state is absent. Parent paths must be trusted.
// virtual permits zero stat size for procfs pseudo-files; ordinary
// files require matching observed size, identity and modification time.
// These checks are not a coherent locked snapshot or protection against
// a privileged/same-UID actor. Regular file I/O is not a hard deadline.
func ReadStableRegular(path string,limit int64,private,virtual bool)([]byte,error){
 if path==""||limit<=0||limit>64<<20{return nil,errLocalRead}
 valid:=func(fi os.FileInfo)bool{
  return fi.Mode().IsRegular()&&fi.Size()>=0&&(!private||fi.Mode().Perm()&0077==0)
 }
 initial,e:=os.Lstat(path)
 if errors.Is(e,os.ErrNotExist){return nil,os.ErrNotExist}
 if e!=nil||!valid(initial){return nil,errLocalRead}
 if initial.Size()>limit{return nil,errLocalReadLimit}
 f,e:=os.OpenFile(path,os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC,0)
 if e!=nil{return nil,errLocalRead}
 defer f.Close()
 before,e:=f.Stat()
 same:=func(a,b os.FileInfo)bool{
  return valid(a)&&valid(b)&&os.SameFile(a,b)&&a.Size()==b.Size()&&a.Mode()==b.Mode()&&a.ModTime().Equal(b.ModTime())
 }
 if e!=nil||!same(initial,before){return nil,errLocalRead}
 raw,e:=io.ReadAll(io.LimitReader(f,limit+1))
 if e!=nil{return nil,errLocalRead}
 if int64(len(raw))>limit{return nil,errLocalReadLimit}
 after,e:=f.Stat()
 if e!=nil||!same(before,after)||(!virtual||before.Size()!=0)&&int64(len(raw))!=before.Size(){return nil,errLocalRead}
 current,e:=os.Lstat(path)
 if e!=nil||!same(after,current){return nil,errLocalRead}
 return raw,nil
}
