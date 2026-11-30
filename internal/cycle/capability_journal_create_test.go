package cycle

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

func TestCapabilityInitialJournalCreateAndAdvance(t *testing.T){
	for _,recovery:=range []bool{false,true}{
		j:=capabilityJournalFixture(t)
		if recovery{j=capabilityRecoveryJournalFixture(t)}
		r,d,_:=capabilityReaderFixture(t,j,false)
		if err:=os.Remove(r.Controller.Journal.Path);err!=nil{t.Fatal(err)}
		prior,err:=os.ReadFile(r.Committed.Path);if err!=nil{t.Fatal(err)}
		got,err:=createCapabilityJournalFile(context.Background(),r,j,d)
		if err!=nil||!reflect.DeepEqual(got,j){t.Fatal("initial create failed",err)}
		raw,err:=os.ReadFile(r.Controller.Journal.Path);if err!=nil{t.Fatal(err)}
		want,err:=control.EncodeCapabilityJournal(j);if err!=nil||!bytes.Equal(raw,want){t.Fatal("noncanonical initial journal",err)}
		fi,err:=os.Lstat(r.Controller.Journal.Path);if err!=nil||fi.Mode().Perm()!=0600{t.Fatal("initial file mode",err)}
		if _,err=createCapabilityJournalFile(context.Background(),r,j,d);err==nil{t.Fatal("existing journal replaced")}
		after,err:=os.ReadFile(r.Controller.Journal.Path);if err!=nil||!bytes.Equal(after,raw){t.Fatal("existing journal changed",err)}
		stage:=&capabilityStageGuardSim{capabilityKernelFake:capabilityKernelFixture(j,false,false,false),journal:r.Controller.Journal}
		if done,err:=capabilitySimStageGuardOne(context.Background(),r,stage,d,true);err!=nil||done{t.Fatal("created journal cannot advance",err)}
		after,err=os.ReadFile(r.Committed.Path);if err!=nil||!bytes.Equal(after,prior){t.Fatal("committed state changed",err)}
	}
}
func TestCapabilityInitialJournalRejectsConflicts(t *testing.T){
	for _,name:=range []string{"existing","legacy","corrupt","symlink","stale","nonpristine","wrong_side","busy","canceled","public_parent","lock_alias"}{
		t.Run(name,func(t *testing.T){
			j:=capabilityJournalFixture(t)
			r,d,_:=capabilityReaderFixture(t,j,name=="wrong_side")
			path:=r.Controller.Journal.Path
			ctx,cancel:=context.WithCancel(context.Background());defer cancel()
			if name!="existing"{if err:=os.Remove(path);err!=nil{t.Fatal(err)}}
			switch name{
			case "legacy","corrupt":
				raw:=[]byte("{");if name=="legacy"{raw=[]byte("{\"schema\":1}")}
				if err:=os.WriteFile(path,raw,0600);err!=nil{t.Fatal(err)}
			case "symlink":if err:=os.Symlink(r.Committed.Path,path);err!=nil{t.Fatal(err)}
			case "stale":d="stale"
			case "nonpristine":
				j=capabilityAdvance(t,j,CapabilityJournalStep{Kind:"stage",Name:j.Firewall.After.Final[0].Name,Status:"started"})
				var err error;d,err=control.CapabilityJournalFingerprint(j);if err!=nil{t.Fatal(err)}
			case "busy":l,err:=runlock.Acquire(r.Controller.LockPath);if err!=nil{t.Fatal(err)};defer l.Release()
			case "canceled":cancel()
			case "public_parent":if err:=os.Chmod(filepath.Dir(path),0755);err!=nil{t.Fatal(err)}
			case "lock_alias":if err:=os.Link(r.Committed.Path,r.Controller.LockPath);err!=nil{t.Fatal(err)}
			}
			before,e:=os.ReadFile(path)
			prior,err:=os.ReadFile(r.Committed.Path);if err!=nil{t.Fatal(err)}
			got,err:=createCapabilityJournalFile(ctx,r,j,d)
			if err==nil||!reflect.DeepEqual(got,control.CapabilityJournal{}){t.Fatalf("invalid create admitted %+v / %v",got,err)}
			after,err:=os.ReadFile(path)
			if os.IsNotExist(e){if !os.IsNotExist(err){t.Fatal("unexpected initial journal")}}else if e!=nil||err!=nil||!bytes.Equal(after,before){t.Fatal("existing evidence changed",e,err)}
			after,err=os.ReadFile(r.Committed.Path);if err!=nil||!bytes.Equal(after,prior){t.Fatal("committed file changed",err)}
		})
	}
}
