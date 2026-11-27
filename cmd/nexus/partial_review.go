package main

import (
 "encoding/hex"
 "encoding/json"
 "errors"
 "io"
 "os"
 "syscall"

 "github.com/Allukardh/Merlin-Nexus/internal/cycle"
)

const partialReviewUsage = "usage: nexus partial-review --input FILE|- --fingerprint SHA256; offline review only"

// Never echo paths, parser fragments, input bytes or raw evidence in
// errors. The saved full document can contain private LAN identities.
var errPartialReviewInput = errors.New("partial-review requires a readable private regular evidence file or bounded stdin")
var errPartialReviewEvidence = errors.New("partial-review evidence invalid, incomplete or fingerprint mismatch")

func parsePartialReview(args []string)(input,fingerprint string,err error){
 if len(args)!=4{return "","",errors.New(partialReviewUsage)}
 for i:=0;i<len(args);i+=2{
  switch args[i]{
  case "--input":
   if input!=""||args[i+1]==""{return "","",errors.New(partialReviewUsage)}
   input=args[i+1]
  case "--fingerprint":
   if fingerprint!=""||args[i+1]==""{return "","",errors.New(partialReviewUsage)}
   fingerprint=args[i+1]
  default:return "","",errors.New(partialReviewUsage)
  }
 }
 b,e:=hex.DecodeString(fingerprint)
 if input==""||e!=nil||len(b)!=32||hex.EncodeToString(b)!=fingerprint{return "","",errors.New(partialReviewUsage)}
 return input,fingerprint,nil
}

func privateReviewFile(fi os.FileInfo)bool{
 return fi.Mode().IsRegular()&&fi.Mode().Perm()&0077==0&&fi.Size()>0&&fi.Size()<=cycle.MaxManualPartialEvidenceBytes
}

// Read no more than the evidence bound plus one byte. File paths must
// refer to private regular files, not a symlink, FIFO or device. Linux
// O_NONBLOCK and O_NOFOLLOW also protect the final path component if it
// is replaced between Lstat and open. No file is created or modified.
func readPartialReviewInput(input string,stdin io.Reader)([]byte,error){
 r:=stdin
 var file *os.File
 var before os.FileInfo
 if input!="-"{
  fi,e:=os.Lstat(input);if e!=nil||!privateReviewFile(fi){return nil,errPartialReviewInput}
  file,e=os.OpenFile(input,os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW,0)
  if e!=nil{return nil,errPartialReviewInput}
  defer file.Close()
  before,e=file.Stat();if e!=nil||!privateReviewFile(before)||!os.SameFile(fi,before){return nil,errPartialReviewInput}
  r=file
 }
 if r==nil{return nil,errPartialReviewInput}
 raw,e:=io.ReadAll(io.LimitReader(r,int64(cycle.MaxManualPartialEvidenceBytes)+1))
 if e!=nil||len(raw)==0||len(raw)>cycle.MaxManualPartialEvidenceBytes{return nil,errPartialReviewInput}
 if file!=nil{
  after,e:=file.Stat()
  if e!=nil||!privateReviewFile(after)||!os.SameFile(before,after)||before.Size()!=after.Size()||int64(len(raw))!=before.Size()||!before.ModTime().Equal(after.ModTime()){return nil,errPartialReviewInput}
 }
 return raw,nil
}

// Pure review of supplied bytes: no firmware runner, control lock,
// journal, worker, probe or execution adapter. Output is only the bounded
// advisory summary; successful review is not approval or fresh proof.
func runPartialReview(args []string,stdin io.Reader,stdout io.Writer)error{
 input,fp,e:=parsePartialReview(args);if e!=nil{return e}
 raw,e:=readPartialReviewInput(input,stdin);if e!=nil{return e}
 review,e:=cycle.ReviewManualPartialEvidence(raw,fp);if e!=nil{return errPartialReviewEvidence}
 if stdout==nil{return errors.New("partial-review output unavailable")}
 b,e:=json.MarshalIndent(review,"","  ");if e!=nil||len(b)+1>2048{return errors.New("partial-review summary unavailable")}
 b=append(b,'\n')
 n,e:=stdout.Write(b);if e!=nil||n!=len(b){return errors.New("partial-review output failed")}
 return nil
}
