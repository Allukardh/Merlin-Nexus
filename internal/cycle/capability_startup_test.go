package cycle

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/Allukardh/Merlin-Nexus/internal/config"
	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

type capabilityStartupBoot struct{boot string}
func(f capabilityStartupBoot)ReadFile(path string)([]byte,error){
	if path!="/proc/sys/kernel/random/boot_id"{return nil,fmt.Errorf("unexpected startup file read")}
	return []byte(f.boot),nil
}
func TestCapabilityStartupHoldBeforeLegacyDiscovery(t *testing.T){
	for _,name:=range []string{"pending_before","pending_after","committed_only","missing_prior","wrong_boot","foreign_journal","corrupt","unknown_side"}{
		t.Run(name,func(t *testing.T){
			j:=capabilityJournalFixture(t)
			r,d,_:=capabilityReaderFixture(t,j,name=="pending_after"||name=="committed_only"||name=="foreign_journal")
			path:=r.Controller.Journal.Path
			boot:=j.Identity.BootID
			switch name{
			case "committed_only":if err:=os.Remove(path);err!=nil{t.Fatal(err)}
			case "missing_prior":if err:=os.Remove(r.Committed.Path);err!=nil{t.Fatal(err)}
			case "wrong_boot":boot="aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
			case "foreign_journal":if err:=os.WriteFile(path,[]byte("{\"schema\":1}"),0600);err!=nil{t.Fatal(err)}
			case "corrupt":if err:=os.WriteFile(path,[]byte("{\"schema\":2}"),0600);err!=nil{t.Fatal(err)}
			case "unknown_side":if err:=os.WriteFile(r.Committed.Path,[]byte("{}"),0600);err!=nil{t.Fatal(err)}
			}
			beforeJ,_:=os.ReadFile(path);beforeS,_:=os.ReadFile(r.Committed.Path)
			f:=capabilityKernelFixture(j,false,false,false)
			g:=MetadataGate{Runner:f,Files:capabilityStartupBoot{boot},Store:r.Committed,Hooks:"unused",Clock:func()time.Time{return time.Unix(200,0)}}
			p,err:=config.Adaptive("balanced");if err!=nil{t.Fatal(err)}
			got,err:=g.InspectLifecycle(context.Background(),r.Controller,p)
			positive:=name=="pending_before"||name=="pending_after"||name=="committed_only"
			if positive{
				if err!=nil||got.Proposal.Action!="blocked"||got.Proposal.ApplyEnabled||got.Proposal.NeedsSample||got.CommittedDigest==""{t.Fatal("startup not held",got,err)}
				if name=="committed_only"{
					if got.PendingDigest!=""||got.CommittedDigest!=j.Identity.AfterDigest{t.Fatal("wrong committed-only binding",got)}
				}else if got.PendingDigest!=d||got.PendingPhase!=j.Phase{t.Fatal("wrong pending binding",got)}
			}else if err==nil{t.Fatal("invalid startup accepted",got)}
			if f.calls!=0{t.Fatal("legacy kernel discovery reached")}
			afterJ,_:=os.ReadFile(path);afterS,_:=os.ReadFile(r.Committed.Path)
			if !bytes.Equal(beforeJ,afterJ)||!bytes.Equal(beforeS,afterS){t.Fatal("startup modified evidence")}
			// Legacy store still cannot load or overwrite capability state.
			if name=="committed_only"{if _,err=r.Committed.Load(boot);err==nil{t.Fatal("legacy loaded capability record")};if err=r.Committed.Save(runtime.Record{BootID:boot},boot);err==nil{t.Fatal("legacy accepted invalid replacement")}}
		})
	}
}
