package cycle

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"errors"
	"strings"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

func TestCapabilityJournalFileAdvancesOnlyExactStep(t *testing.T){
	j:=capabilityJournalFixture(t)
	r,d,_:=capabilityReaderFixture(t,j,false)
	s:=CapabilityJournalStep{Kind:"stage",Name:j.Firewall.After.Final[0].Name,Status:"started"}
	got,err:=advanceCapabilityJournalFile(context.Background(),r.Controller,d,s,j.UpdatedUnix+1)
	if err!=nil{t.Fatal(err)}
	want,err:=AdvanceCapabilityJournal(j,d,s,j.UpdatedUnix+1)
	if err!=nil||!reflect.DeepEqual(got,want){t.Fatal("noncanonical successor",err)}
	cur,err:=r.Controller.Journal.LoadCapability()
	if err!=nil||cur==nil||!reflect.DeepEqual(*cur,want){t.Fatal("incorrect persisted journal",err)}
	fi,err:=os.Lstat(r.Controller.Journal.Path)
	if err!=nil||fi.Mode().Perm()!=0600{t.Fatal("journal mode",err)}
	raw,err:=os.ReadFile(r.Controller.Journal.Path);if err!=nil{t.Fatal(err)}
	if _,err=advanceCapabilityJournalFile(context.Background(),r.Controller,d,s,j.UpdatedUnix+2);err==nil{t.Fatal("stale write admitted")}
	after,err:=os.ReadFile(r.Controller.Journal.Path);if err!=nil||!bytes.Equal(raw,after){t.Fatal("stale write changed evidence",err)}
	// Legacy writer must still reject this journal.
	if _,err=r.Controller.Journal.Load();err==nil{t.Fatal("legacy admitted capability journal")}
}
func TestCapabilityJournalFileRefusesInvalidOrAmbiguousState(t *testing.T){
	for _,name:=range []string{"stale","phase","time","busy","canceled","legacy","corrupt","absent","public_file","public_parent","symlink","lock_alias"}{
		t.Run(name,func(t *testing.T){
			j:=capabilityJournalFixture(t)
			r,d,_:=capabilityReaderFixture(t,j,false)
			s:=CapabilityJournalStep{Kind:"stage",Name:j.Firewall.After.Final[0].Name,Status:"started"}
			ctx,cancel:=context.WithCancel(context.Background());defer cancel()
			now:=j.UpdatedUnix+1
			path:=r.Controller.Journal.Path
			switch name{
			case "stale":d="stale"
			case "phase":s=CapabilityJournalStep{Kind:"phase",Phase:"capability_persist"}
			case "time":now=j.UpdatedUnix-1
			case "busy":
				l,err:=runlock.Acquire(r.Controller.LockPath);if err!=nil{t.Fatal(err)};defer l.Release()
			case "canceled":cancel()
			case "legacy":
				if err:=os.WriteFile(path,[]byte("{\"schema\":1}"),0600);err!=nil{t.Fatal(err)}
			case "corrupt":
				if err:=os.WriteFile(path,[]byte("{"),0600);err!=nil{t.Fatal(err)}
			case "absent":
				if err:=os.Remove(path);err!=nil{t.Fatal(err)}
			case "public_file":
				if err:=os.Chmod(path,0644);err!=nil{t.Fatal(err)}
			case "public_parent":
				if err:=os.Chmod(filepath.Dir(path),0755);err!=nil{t.Fatal(err)}
			case "symlink":
				target:=path+".target"
				if err:=os.Rename(path,target);err!=nil{t.Fatal(err)}
				if err:=os.Symlink(target,path);err!=nil{t.Fatal(err)}
			case "lock_alias":
				if err:=os.Link(path,r.Controller.LockPath);err!=nil{t.Fatal(err)}
			}
			before,readErr:=os.ReadFile(path)
			got,err:=advanceCapabilityJournalFile(ctx,r.Controller,d,s,now)
			if err==nil||!reflect.DeepEqual(got,control.CapabilityJournal{}){t.Fatalf("invalid accepted %+v / %v",got,err)}
			// Distinguish key negative cases from unrelated setup failures.
			switch name{
			case "busy":if !errors.Is(err,runlock.ErrBusy){t.Fatalf("expected busy, got %v",err)}
			case "canceled":if !errors.Is(err,context.Canceled){t.Fatalf("expected cancellation, got %v",err)}
			case "public_parent":if !strings.Contains(err.Error(),"parent not private"){t.Fatalf("expected private parent rejection, got %v",err)}
			case "lock_alias":if !strings.Contains(err.Error(),"aliases control lock"){t.Fatalf("expected lock alias rejection, got %v",err)}
			case "stale","time":if !strings.Contains(err.Error(),"stale journal identity or timestamp"){t.Fatalf("expected identity/time rejection, got %v",err)}
			case "phase":if !strings.Contains(err.Error(),"invalid capability phase edge"){t.Fatalf("expected phase rejection, got %v",err)}
			}
			after,e:=os.ReadFile(path)
			if name=="absent"{if !os.IsNotExist(e){t.Fatal("journal recreated")};return}
			if readErr!=nil||e!=nil||!bytes.Equal(before,after){t.Fatal("rejected write changed evidence",readErr,e)}
			if name=="symlink"{fi,e:=os.Lstat(path);if e!=nil||fi.Mode()&os.ModeSymlink==0{t.Fatal("symlink replaced")}}
		})
	}
}
