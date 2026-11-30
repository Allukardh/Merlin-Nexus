package cycle

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

func TestCapabilityJournalFileWriteFaultBoundaries(t *testing.T){
	for _,boundary:=range []string{"before_replace","after_replace","after_sync"}{
		t.Run(boundary,func(t *testing.T){
			j:=capabilityJournalFixture(t)
			r,d,_:=capabilityReaderFixture(t,j,false)
			step:=CapabilityJournalStep{Kind:"stage",Name:j.Firewall.After.Final[0].Name,Status:"started"}
			now:=j.UpdatedUnix+1
			want,err:=AdvanceCapabilityJournal(j,d,step,now)
			if err!=nil{t.Fatal(err)}
			priorRaw,err:=os.ReadFile(r.Controller.Journal.Path);if err!=nil{t.Fatal(err)}
			committed,err:=os.ReadFile(r.Committed.Path);if err!=nil{t.Fatal(err)}
			lock,err:=runlock.Acquire(r.Controller.LockPath);if err!=nil{t.Fatal(err)}
			defer lock.Release()
			injected:=errors.New("simulated journal interruption")
			calls:=0
			got,err:=advanceCapabilityJournalFileWithCheckpoints(context.Background(),r.Controller.Journal,d,step,now,func(at string)error{
				if at==boundary{calls++;return injected}
				return nil
			})
			if !errors.Is(err,injected)||calls!=1||!reflect.DeepEqual(got,control.CapabilityJournal{}){t.Fatalf("ambiguous success %+v / %v",got,err)}
			cur,err:=r.Controller.Journal.LoadCapability();if err!=nil||cur==nil{t.Fatal("journal missing",err)}
			if boundary=="before_replace"{
				raw,err:=os.ReadFile(r.Controller.Journal.Path)
				if err!=nil||!bytes.Equal(raw,priorRaw){t.Fatal("prior journal changed",err)}
				// Explicit re-observation shows the same prior step.
				fp,err:=control.CapabilityJournalFingerprint(*cur)
				if err!=nil||fp!=d{t.Fatal("prior identity changed",err)}
				next,err:=advanceCapabilityJournalFileLocked(context.Background(),r.Controller.Journal,fp,step,now)
				if err!=nil||!reflect.DeepEqual(next,want){t.Fatal("reobserved step failed",err)}
			}else{
				if !reflect.DeepEqual(*cur,want){t.Fatal("unexpected visible successor")}
				if _,err=advanceCapabilityJournalFileLocked(context.Background(),r.Controller.Journal,d,step,now);err==nil{t.Fatal("blind retry admitted")}
			}
			after,err:=os.ReadFile(r.Committed.Path);if err!=nil||!bytes.Equal(after,committed){t.Fatal("committed state changed",err)}
			temps,err:=filepath.Glob(filepath.Join(filepath.Dir(r.Controller.Journal.Path),".capability-journal-*"))
			if err!=nil||len(temps)!=0{t.Fatal("temporary journal leaked",temps,err)}
		})
	}
}
func TestCapabilityJournalFileRechecksBeforeRename(t *testing.T){
	j:=capabilityJournalFixture(t)
	r,d,_:=capabilityReaderFixture(t,j,false)
	step:=CapabilityJournalStep{Kind:"stage",Name:j.Firewall.After.Final[0].Name,Status:"started"}
	other,err:=AdvanceCapabilityJournal(j,d,step,j.UpdatedUnix+2)
	if err!=nil{t.Fatal(err)}
	raw,err:=control.EncodeCapabilityJournal(other);if err!=nil{t.Fatal(err)}
	lock,err:=runlock.Acquire(r.Controller.LockPath);if err!=nil{t.Fatal(err)}
	defer lock.Release()
	got,err:=advanceCapabilityJournalFileWithCheckpoints(context.Background(),r.Controller.Journal,d,step,j.UpdatedUnix+1,func(at string)error{
		if at=="before_replace"{return os.WriteFile(r.Controller.Journal.Path,raw,0600)}
		return nil
	})
	if err==nil||!reflect.DeepEqual(got,control.CapabilityJournal{}){t.Fatal("changed journal overwritten")}
	after,err:=os.ReadFile(r.Controller.Journal.Path);if err!=nil||!bytes.Equal(after,raw){t.Fatal("new evidence lost",err)}
}
