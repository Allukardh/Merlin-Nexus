package cycle

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// createCapabilityJournalFile creates only the exact pristine documentary
// record. No native caller. The committed side must match the reconstructed
// prior record under the existing control lock. The future controller must
// additionally establish independent live admission before starting a stage.
// The final name is published without replacement, even if another file
// appears after the absence check. Unsupported hard-link semantics fail closed.
func createCapabilityJournalFile(ctx context.Context,r CapabilityRecoveryReader,j control.CapabilityJournal,expected string)(out control.CapabilityJournal,err error){
	if ctx==nil||expected==""||r.Controller.LockPath==""||r.Controller.Journal.Path==""||r.Committed.Path==""{
		return out,fmt.Errorf("explicit initial journal inputs required")
	}
	if err=ctx.Err();err!=nil{return out,err}
	jpath,spath,lpath:=r.Controller.Journal.Path,r.Committed.Path,r.Controller.LockPath
	for _,pair:=range [][2]string{{jpath,spath},{jpath,lpath},{spath,lpath}}{
		if filepath.Clean(pair[0])==filepath.Clean(pair[1]){return out,fmt.Errorf("initial journal path alias")}
	}
	if err=capabilityJournalPrivateParent(jpath);err!=nil{return out,err}
	if err=capabilityJournalPrivateParent(spath);err!=nil{return out,err}
	if err=capabilityJournalAbsent(jpath);err!=nil{return out,err}
	if err=j.Validate();err!=nil{return out,err}
	si,err:=os.Lstat(spath)
	if j.Identity.BeforeAbsent {
		if !errors.Is(err,os.ErrNotExist){return out,fmt.Errorf("initial capability requires absent committed file")}
	}else if err!=nil||!si.Mode().IsRegular()||si.Mode().Perm()&0077!=0{return out,fmt.Errorf("invalid committed file shape")}
	if li,e:=os.Lstat(lpath);e==nil{
		if !li.Mode().IsRegular()||li.Mode().Perm()&0077!=0||(si!=nil&&os.SameFile(si,li)){return out,fmt.Errorf("invalid control lock or committed alias")}
	}else if !errors.Is(e,os.ErrNotExist){return out,e}
	lock,err:=runlock.Acquire(lpath)
	if err!=nil{return out,err}
	defer func(){err=errors.Join(err,lock.Release());if err!=nil{out=control.CapabilityJournal{}}}()
	return createCapabilityJournalFileLocked(ctx,r,j,expected)
}

func capabilityJournalAbsent(path string)error{
	if _,err:=os.Lstat(path);errors.Is(err,os.ErrNotExist){return nil}else if err!=nil{return err}
	return fmt.Errorf("existing journal evidence must be preserved")
}

// Caller holds the shared lock. This narrow function is not an admission
// API. No creation of directories or replacement of existing evidence.
func createCapabilityJournalFileLocked(ctx context.Context,r CapabilityRecoveryReader,j control.CapabilityJournal,expected string)(control.CapabilityJournal,error){
	var zero control.CapabilityJournal
	if err:=ctx.Err();err!=nil{return zero,err}
	want,err:=canonicalCapabilityPreparation(j)
	if err!=nil{return zero,err}
	if !reflect.DeepEqual(j,want){return zero,fmt.Errorf("initial journal must be pristine canonical preparation")}
	fp,err:=control.CapabilityJournalFingerprint(want)
	if err!=nil||fp!=expected{return zero,fmt.Errorf("initial journal identity mismatch")}
	path:=r.Controller.Journal.Path
	if err=capabilityJournalPrivateParent(path);err!=nil{return zero,err}
	if err=capabilityJournalPrivateParent(r.Committed.Path);err!=nil{return zero,err}
	if err=capabilityJournalAbsent(path);err!=nil{return zero,err}
	prior,err:=capabilityPreparationPrior(r,want)
	if err!=nil{return zero,err}
	raw,err:=control.EncodeCapabilityJournal(want)
	if err!=nil{return zero,err}
	dir:=filepath.Dir(path)
	f,err:=os.CreateTemp(dir,".capability-initial-*")
	if err!=nil{return zero,err}
	tmp:=f.Name()
	defer os.Remove(tmp)
	defer f.Close()
	if _,err=f.Write(raw);err!=nil{return zero,err}
	if err=f.Sync();err!=nil{return zero,err}
	if err=f.Close();err!=nil{return zero,err}
	if err=ctx.Err();err!=nil{return zero,err}
	if err=capabilityJournalPrivateParent(path);err!=nil{return zero,err}
	if err=capabilityJournalPrivateParent(r.Committed.Path);err!=nil{return zero,err}
	again,err:=capabilityPreparationPrior(r,want)
	if err!=nil||!bytes.Equal(again,prior){return zero,fmt.Errorf("prior committed bytes changed")}
	// Link publishes a fully written inode, with no overwrite of existing
	// files, symlinks or unknown journals. It is not a power-loss guarantee.
	if err=os.Link(tmp,path);err!=nil{return zero,err}
	if err=os.Remove(tmp);err!=nil{return zero,err}
	parent,err:=os.Open(dir)
	if err!=nil{return zero,err}
	if err=errors.Join(parent.Sync(),parent.Close());err!=nil{return zero,err}
	got,err:=systemio.ReadStableRegular(path,8<<20,true,false)
	if err!=nil||!bytes.Equal(got,raw){return zero,fmt.Errorf("initial journal readback mismatch")}
	again,err=capabilityPreparationPrior(r,want)
	if err!=nil||!bytes.Equal(again,prior){return zero,fmt.Errorf("committed bytes changed after initial creation")}
	return want,nil
}

// Only absence of the directory entry is accepted for first preparation;
// a null file, dangling symlink, unreadable path or idle record is not an
// absent prior. Ordinary transactions retain their exact prior-byte check.
func capabilityPreparationPrior(r CapabilityRecoveryReader, j control.CapabilityJournal) ([]byte,error) {
 if j.Identity.BeforeAbsent {
  if err:=capabilityJournalAbsent(r.Committed.Path);err!=nil{return nil,err}
  return nil,nil
 }
 side,raw,err:=r.readSide(j)
 if err!=nil||side!=j.Identity.BeforeDigest{return nil,fmt.Errorf("exact prior committed side required")}
 return raw,nil
}
