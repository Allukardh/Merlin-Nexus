package cycle

import (
 "bytes"
 "context"
 "encoding/json"
 "os"
 "path/filepath"
 "reflect"
 "sync"
 "testing"
)

func TestManualPartialPrivateExportRoundTrip(t *testing.T){
 ctx:=context.Background()
 for _,overlay:=range []bool{false,true}{
  f,files,g,p,prior:=partialProofFixture(t,overlay)
  obs,v:=manualBoundaryEvidence(t,ctx,g,f.ctl,p,SelectManualPartialInitial)
  n:=f.k.writes;raw:=files.raw
  dir:=t.TempDir();if e:=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
  result,e:=ExportManualPartialEvidence(dir,"initial.json",obs)
  if e!=nil||!result.Published||!result.Durable||result.ApplyEnabled||result.Fingerprint!=obs.Fingerprint{t.Fatal(result,e)}
  path:=filepath.Join(dir,"initial.json")
  info,e:=os.Lstat(path);if e!=nil||!info.Mode().IsRegular()||info.Mode().Perm()!=0600{t.Fatal(info,e)}
  saved,e:=os.ReadFile(path);if e!=nil{t.Fatal(e)}
  canonical,e:=EncodeManualPartialEvidence(v)
  if e!=nil||!bytes.Equal(saved,canonical.Evidence)||len(saved)!=result.CanonicalBytes{t.Fatal("canonical export differs",e)}
  decoded,e:=DecodeManualPartialEvidence(saved,result.Fingerprint)
  if e!=nil||!reflect.DeepEqual(decoded,v){t.Fatal("round trip differs",e)}
  review,e:=ReviewManualPartialEvidence(saved,result.Fingerprint)
  if e!=nil||review.ApplyEnabled||!review.RecordedEvidenceOnly||!review.FreshProofRequired{t.Fatal(review,e)}
  if again,e:=ExportManualPartialEvidence(dir,"initial.json",obs);e==nil||again.Published||again.Durable{t.Fatal(again,e)}
  unchanged,e:=os.ReadFile(path);if e!=nil||!bytes.Equal(saved,unchanged){t.Fatal("existing evidence replaced",e)}
  entries,e:=os.ReadDir(dir);if e!=nil||len(entries)!=1||entries[0].Name()!="initial.json"{t.Fatal(entries,e)}
  if f.k.writes!=n||files.raw!=raw{t.Fatal("export modified native state")}
  if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
  if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal(j,e)}
 }
}

func TestManualPartialPrivateExportRefusesUnsafeDestinations(t *testing.T){
 ctx:=context.Background()
 f,_,g,p,_:=partialProofFixture(t,true)
 obs,_:=manualBoundaryEvidence(t,ctx,g,f.ctl,p,SelectManualPartialInitial)
 dir:=t.TempDir();if e:=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
 public:=filepath.Join(dir,"public");if e:=os.Mkdir(public,0755);e!=nil{t.Fatal(e)}
 if e:=os.Chmod(public,0755);e!=nil{t.Fatal(e)}
 linkdir:=filepath.Join(dir,"linkdir");if e:=os.Symlink(dir,linkdir);e!=nil{t.Fatal(e)}
 original:=filepath.Join(dir,"original.json");if e:=os.WriteFile(original,[]byte("sentinel"),0600);e!=nil{t.Fatal(e)}
 linked:=filepath.Join(dir,"linked.json");if e:=os.Symlink(original,linked);e!=nil{t.Fatal(e)}
 refuse:=func(d,name string,v ManualPartialObservation){
  t.Helper();r,e:=ExportManualPartialEvidence(d,name,v)
  if e==nil||r.Published||r.Durable||r.ApplyEnabled||r.Fingerprint!=""{t.Fatal(r,e)}
 }
 for _,d:=range []string{"","relative","/",public,linkdir,original,filepath.Join(dir,"missing"),dir+"/."}{refuse(d,"fresh.json",obs)}
 for _,name:=range []string{"","../outside.json","sub/file.json","/absolute.json",".hidden.json","bad name.json","no-extension","original.json","linked.json"}{refuse(dir,name,obs)}
 bad:=obs;bad.Fingerprint="stale";refuse(dir,"fresh.json",bad)
 bad=obs;bad.Evidence=append(append([]byte{},obs.Evidence...),[]byte(" {}")...);refuse(dir,"fresh.json",bad)
 bad=obs;bad.Evidence=make([]byte,MaxManualPartialEvidenceBytes+1);refuse(dir,"fresh.json",bad)
 got,e:=os.ReadFile(original);if e!=nil||string(got)!="sentinel"{t.Fatal("original changed",e)}
 target,e:=os.Readlink(linked);if e!=nil||target!=original{t.Fatal("symlink changed",e)}
 entries,e:=os.ReadDir(dir);if e!=nil||len(entries)!=4{t.Fatal(entries,e)}
}

func TestManualPartialPrivateExportConcurrentNoClobber(t *testing.T){
 ctx:=context.Background()
 f,_,g,p,_:=partialProofFixture(t,true)
 obs,_:=manualBoundaryEvidence(t,ctx,g,f.ctl,p,SelectManualPartialInitial)
 dir:=t.TempDir();if e:=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
 type response struct{r ManualPartialExportResult;e error}
 results:=make(chan response,2)
 start:=make(chan struct{});var wg sync.WaitGroup
 for i:=0;i<2;i++{wg.Add(1);go func(){defer wg.Done();<-start;r,e:=ExportManualPartialEvidence(dir,"shared.json",obs);results<-response{r,e}}()}
 close(start);wg.Wait();close(results)
 wins:=0
 for x:=range results{
  if x.e==nil{if !x.r.Published||!x.r.Durable{t.Fatal(x)};wins++}else if x.r.Published||x.r.Durable{t.Fatal(x)}
 }
 if wins!=1{t.Fatal("expected exactly one publisher",wins)}
 entries,e:=os.ReadDir(dir);if e!=nil||len(entries)!=1||entries[0].Name()!="shared.json"{t.Fatal(entries,e)}
 saved,e:=os.ReadFile(filepath.Join(dir,"shared.json"));if e!=nil{t.Fatal(e)}
 var compact bytes.Buffer;if e=json.Compact(&compact,obs.Evidence);e!=nil||!bytes.Equal(saved,compact.Bytes()){t.Fatal("published document differs",e)}
 if _,e=ReviewManualPartialEvidence(saved,obs.Fingerprint);e!=nil{t.Fatal(e)}
}
