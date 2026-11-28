package cycle

import (
 "bytes"
 "encoding/json"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "regexp"
 "syscall"
)

// Export is deliberately separate from collection and execution. It
// accepts a previously collected observation and publishes canonical
// bytes only in an existing explicitly private directory. No firmware,
// state, journal, worker, or control-lock adapter is accepted.
type ManualPartialExportResult struct {
 Fingerprint string `json:"fingerprint,omitempty"`
 CanonicalBytes int `json:"canonical_bytes,omitempty"`
 Published bool `json:"published"`
 Durable bool `json:"durable"`
 ApplyEnabled bool `json:"apply_enabled"`
}

var errManualExportEvidence=errors.New("partial evidence export refused: invalid evidence")
var errManualExportDirectory=errors.New("partial evidence export requires an existing private directory and simple JSON filename")
var errManualExportWrite=errors.New("partial evidence export could not complete private publication")
var manualExportName=regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,95}\.json$`)

func manualExportPrivateDirectory(fi os.FileInfo)bool{
 st,ok:=fi.Sys().(*syscall.Stat_t)
 return ok&&fi.IsDir()&&fi.Mode().Perm()==0700&&st.Uid==uint32(os.Geteuid())
}

// ExportManualPartialEvidence publishes without replacing any existing
// destination (including symlinks). Linux procfs anchors all operations
// to the opened directory descriptor, even if its pathname changes.
// The caller must select a trusted parent path; this is not isolation
// from privileged or same-UID interference. A failure after publication
// is reported as Published=true, Durable=false, not as a safe retry.
func ExportManualPartialEvidence(directory,name string,obs ManualPartialObservation)(out ManualPartialExportResult,err error){
 review,e:=ReviewManualPartialEvidence(obs.Evidence,obs.Fingerprint)
 if e!=nil{return out,errManualExportEvidence}
 var compact bytes.Buffer
 if e=json.Compact(&compact,obs.Evidence);e!=nil||compact.Len()!=review.CanonicalBytes{return out,errManualExportEvidence}
 if !filepath.IsAbs(directory)||filepath.Clean(directory)!=directory||directory=="/"||!manualExportName.MatchString(name){return out,errManualExportDirectory}
 initial,e:=os.Lstat(directory)
 if e!=nil||!manualExportPrivateDirectory(initial){return out,errManualExportDirectory}
 d,e:=os.OpenFile(directory,os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC,0)
 if e!=nil{return out,errManualExportDirectory}
 defer d.Close()
 opened,e:=d.Stat()
 if e!=nil||!manualExportPrivateDirectory(opened)||!os.SameFile(initial,opened){return out,errManualExportDirectory}
 anchor:=fmt.Sprintf("/proc/self/fd/%d",d.Fd())
 anchorInfo,e:=os.Stat(anchor)
 if e!=nil||!os.SameFile(opened,anchorInfo){return out,errManualExportDirectory}
 tmp,e:=os.CreateTemp(anchor,".partial-evidence-*")
 if e!=nil{return out,errManualExportWrite}
 temp:=tmp.Name()
 cleanup:=true
 defer func(){
  _=tmp.Close()
  if cleanup{if e:=os.Remove(temp);e!=nil&&!errors.Is(e,os.ErrNotExist){err=errors.Join(err,errManualExportWrite)}}
 }()
 if e=tmp.Chmod(0600);e!=nil{return out,errManualExportWrite}
 n,e:=tmp.Write(compact.Bytes())
 if e!=nil||n!=compact.Len(){return out,errManualExportWrite}
 if e=tmp.Sync();e!=nil{return out,errManualExportWrite}
 if e=tmp.Close();e!=nil{return out,errManualExportWrite}
 now,e:=d.Stat()
 if e!=nil||!manualExportPrivateDirectory(now)||!os.SameFile(opened,now){return out,errManualExportDirectory}
 // A hard link is atomic and fails if the destination already exists.
 // Neither Rename (which overwrites) nor check-then-create is sufficient.
 if e=os.Link(temp,filepath.Join(anchor,name));e!=nil{return out,errManualExportWrite}
 out.Fingerprint=review.Fingerprint;out.CanonicalBytes=review.CanonicalBytes;out.Published=true
 if e=os.Remove(temp);e!=nil{return out,errManualExportWrite}
 cleanup=false
 if e=d.Sync();e!=nil{return out,errManualExportWrite}
 out.Durable=true
 return out,nil
}
