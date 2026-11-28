package main

import (
 "encoding/hex"
 "encoding/json"
 "errors"
 "io"

 "github.com/Allukardh/Merlin-Nexus/internal/cycle"
)

const partialOptionsUsage="usage: nexus partial-options --input FILE|- --fingerprint SHA256; saved evidence only"
const partialPrepareUsage="usage: nexus partial-prepare-confirmation --input FILE|- --fingerprint SHA256 --operation OPERATION --ack-fresh-proof-required --ack-native-selection-unchanged; offline preparation only"

func emitPartialOperator(v any,stdout io.Writer)error{
 if stdout==nil{return errors.New("partial operator output unavailable")}
 b,e:=json.MarshalIndent(v,"","  ");if e!=nil||len(b)+1>2048{return errors.New("partial operator summary unavailable")}
 b=append(b,'\n')
 n,e:=stdout.Write(b);if e!=nil||n!=len(b){return errors.New("partial operator output failed")}
 return nil
}

func runPartialOptions(args []string,stdin io.Reader,stdout io.Writer)error{
 input,fp,e:=parsePartialReview(args);if e!=nil{return errors.New(partialOptionsUsage)}
 raw,e:=readPartialReviewInput(input,stdin);if e!=nil{return e}
 options,e:=cycle.ReviewManualPartialOptions(raw,fp);if e!=nil{return errPartialReviewEvidence}
 return emitPartialOperator(options,stdout)
}

// Exactly three value flags and two acknowledgement flags. No inferred
// operation, default acknowledgement, prefix matching or apply flag.
func parsePartialPrepare(args []string)(input string,c cycle.ManualPartialConfirmation,err error){
 reject:=func()(string,cycle.ManualPartialConfirmation,error){return "",cycle.ManualPartialConfirmation{},errors.New(partialPrepareUsage)}
 if len(args)!=8{return reject()}
 for i:=0;i<len(args);i++{
  switch args[i]{
  case "--input","--fingerprint","--operation":
   flag:=args[i];i++
   if i>=len(args)||args[i]==""{return reject()}
   switch flag{
   case "--input":if input!=""{return reject()};input=args[i]
   case "--fingerprint":if c.Fingerprint!=""{return reject()};c.Fingerprint=args[i]
   case "--operation":if c.Operation!=""{return reject()};c.Operation=cycle.ManualPartialOperation(args[i])
   }
  case "--ack-fresh-proof-required":
   if c.AcknowledgeFreshProofRequired{return reject()};c.AcknowledgeFreshProofRequired=true
  case "--ack-native-selection-unchanged":
   if c.AcknowledgeNativeSelectionUnchanged{return reject()};c.AcknowledgeNativeSelectionUnchanged=true
  default:return reject()
  }
 }
 b,e:=hex.DecodeString(c.Fingerprint)
 if input==""||e!=nil||len(b)!=32||hex.EncodeToString(b)!=c.Fingerprint||!c.AcknowledgeFreshProofRequired||!c.AcknowledgeNativeSelectionUnchanged{return reject()}
 switch c.Operation{
 case cycle.ManualPartialForwardStart,cycle.ManualPartialForwardResume,cycle.ManualPartialReverseStart,cycle.ManualPartialReverseResume:
 default:return reject()
 }
 return input,c,nil
}

func runPartialPrepare(args []string,stdin io.Reader,stdout io.Writer)error{
 input,c,e:=parsePartialPrepare(args);if e!=nil{return e}
 raw,e:=readPartialReviewInput(input,stdin);if e!=nil{return e}
 prepared,e:=cycle.PrepareManualPartialConfirmation(raw,c.Fingerprint,c)
 if e!=nil{return errors.New("partial confirmation refused: invalid evidence or incompatible explicit choice")}
 return emitPartialOperator(prepared,stdout)
}
