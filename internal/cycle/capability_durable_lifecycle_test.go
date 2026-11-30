package cycle

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

// Test-only route simulation from the actual modeled reserved rule ledger,
// not from the desired envelope. The native base and neighbor rows are
// fixed fixture facts. This does not model real packet forwarding.
type capabilityDurableAuditFake struct{*capabilityKernelFake}
func(f *capabilityDurableAuditFake)Run(ctx context.Context,n string,args ...string)(string,error){
	if err:=ctx.Err();err!=nil{return "",err}
	if n=="ip"&&strings.Join(args," ")=="-6 neigh show dev br0"{
		return "2001:db8:1::10 lladdr 02:00:00:00:00:10 REACHABLE\n2001:db8:1::11 lladdr 02:00:00:00:00:11 REACHABLE\n",nil
	}
	if n=="ip"&&len(args)>=8&&args[1]=="route"&&args[2]=="get"&&args[4]=="from"&&args[6]=="iif"&&args[7]=="br0"{
		table:=""
		switch args[0]{
		case "-4":
			if len(args)!=8{return "",fmt.Errorf("unexpected IPv4 lookup")}
			switch args[5]{case "192.0.2.10":table="wgc1";case "192.0.2.11":table="wgc2";default:return "",fmt.Errorf("unknown IPv4 fixture")}
			rows,err:=kernelrules.ParseReserved(kernelrules.V4,f.raw[0]);if err!=nil{return "",err}
			for _,r:=range rows{if r.Source==args[5]{table=r.Table}}
		case "-6":
			if len(args)!=10||args[8]!="mark"{return "",fmt.Errorf("unexpected IPv6 lookup")}
			rows,err:=kernelrules.ParseReserved(kernelrules.V6,f.raw[1]);if err!=nil{return "",err}
			for _,r:=range rows{if fmt.Sprintf("0x%x",r.Mark)==args[9]{table=r.Table}}
		default:return "",fmt.Errorf("unknown route family")
		}
		if table==""{return "",fmt.Errorf("missing modeled route")}
		dev:=table;if table=="main"{dev="ppp0"}
		return fmt.Sprintf("%s dev %s table %s",args[3],dev,table),nil
	}
	return f.capabilityKernelFake.Run(ctx,n,args...)
}

func TestCapabilityDurableLifecycleMixedScope(t *testing.T){
	down:=capabilityJournalFixtureScope(t,true)
	up:=capabilitySimSuccessor(t,down,func(in *routing.CapabilityInput){in.Devices[0].IPv6=routing.IPv6Forward;in.WAN6="ppp0"})
	join:=capabilitySimSuccessor(t,down,func(in *routing.CapabilityInput){in.Devices[0].Destination="wgc2";in.Devices[0].IPv6=routing.IPv6Forward})
	leave:=capabilitySimSuccessor(t,join,func(in *routing.CapabilityInput){in.Devices[0].Destination="wan";in.Devices[0].IPv6=routing.IPv6Contain;in.WAN4="ppp0"})
	for _,tc:=range []struct{name string;j control.CapabilityJournal}{{"degrade",down},{"restore",up},{"join_shared_mark",join},{"leave_shared_mark",leave}}{
		for _,rollback:=range []bool{false,true}{
			t.Run(fmt.Sprintf("%s_rollback_%t",tc.name,rollback),func(t *testing.T){
				ctx:=context.Background()
				j:=tc.j
				r,d,_:=capabilityReaderFixture(t,j,false)
				prior,err:=os.ReadFile(r.Committed.Path);if err!=nil{t.Fatal(err)}
				if err=os.Remove(r.Controller.Journal.Path);err!=nil{t.Fatal(err)}
				if _,err=createCapabilityJournalFile(ctx,r,j,d);err!=nil{t.Fatal(err)}
				stage:=&capabilityStageGuardSim{capabilityKernelFake:capabilityKernelFixture(j,false,false,false),journal:r.Controller.Journal}
				for i:=0;i<9;i++{
					done,err:=capabilitySimStageGuardOne(ctx,r,stage,capabilitySimFingerprint(t,r),true)
					if err!=nil||done!=(i==8){t.Fatalf("stage %d: %t / %v",i,done,err)}
				}
				f:=&capabilityApplySim{capabilityKernelFake:stage.capabilityKernelFake,journal:r.Controller.Journal}
				f.afterMutation=func()error{return capabilitySimUnchanged(j,f.capabilityKernelFake,"192.0.2.11","02:00:00:00:00:11")}
				if err=capabilitySimSwitch(ctx,r,f,capabilitySimFingerprint(t,r),true);err!=nil{t.Fatal(err)}
				cur,err:=r.Controller.Journal.LoadCapability();if err!=nil||cur==nil{t.Fatal(err)}
				phase:="capability_persist";if rollback{phase="capability_rollback"}
				if _,err=advanceCapabilityJournalFile(ctx,r.Controller,capabilitySimFingerprint(t,r),CapabilityJournalStep{Kind:"phase",Phase:phase},cur.UpdatedUnix+1);err!=nil{t.Fatal(err)}
				audit:=&capabilityDurableAuditFake{capabilityKernelFake:f.capabilityKernelFake}
				// The independent path/containment claims remain synthetic,
				// while actual kernel/route reads use the shared fake.
				evidence:=func(c control.CapabilityJournal,side string)(string,CapabilityIndependentReader,int64){
					t.Helper()
					fp:=capabilitySimFingerprint(t,r)
					v:=capabilityAuditEvidence(t,c,fp,side)
					return fp,func(_ context.Context,digest,active string)(CapabilityIndependentEvidence,error){
						if digest!=fp||active!=side{return CapabilityIndependentEvidence{},fmt.Errorf("unexpected audit binding")}
						return v,nil
					},v.ObservedUnix
				}
				if rollback{
					if err=capabilitySimSwitch(ctx,r,f,capabilitySimFingerprint(t,r),true);err!=nil{t.Fatal(err)}
				}else{
					cur,err=r.Controller.Journal.LoadCapability();if err!=nil||cur==nil{t.Fatal(err)}
					fp,ind,now:=evidence(*cur,"after")
					l,err:=runlock.Acquire(r.Controller.LockPath);if err!=nil{t.Fatal(err)}
					err=persistCapabilityCommittedLocked(ctx,r,fp,audit,"1.1.1.1","2606:4700:4700::1111",ind,func()int64{return now},10,nil)
					releaseErr:=l.Release()
					if err!=nil||releaseErr!=nil{t.Fatal("actual commit",err,releaseErr)}
				}
				want:=[]byte(j.After);side:="after"
				if rollback{want=prior;side="before"}
				raw,err:=os.ReadFile(r.Committed.Path);if err!=nil||!bytes.Equal(raw,want){t.Fatal("wrong committed bytes before release",err)}
				// Rebind synthetic independent claims to each actual durable
				// receipt, then run the same integrated observation as the
				// writer, under the driver's existing shared lock.
				checked:=0
				confirm:=func(c control.CapabilityJournal,digest string)error{
					checked++
					fp,ind,now:=evidence(c,side)
					if fp!=digest{return fmt.Errorf("release/cleanup journal binding changed")}
					return requireCapabilityRetirementEvidenceLocked(ctx,r,digest,audit,"1.1.1.1","2606:4700:4700::1111",ind,func()int64{return now},10)
				}
				release:=&capabilityReleaseSim{capabilityKernelFake:f.capabilityKernelFake,journal:r.Controller.Journal}
				for i:=0;i<4;i++{
					done,err:=capabilitySimPersistReleaseWithEvidence(ctx,r,release,capabilitySimFingerprint(t,r),true,confirm)
					if err!=nil||done!=(i==3){t.Fatalf("release %d: %t / %v",i,done,err)}
				}
				cur,err=r.Controller.Journal.LoadCapability();if err!=nil||cur==nil{t.Fatal(err)}
				clean:=&capabilityCleanupSim{capabilityKernelFake:f.capabilityKernelFake,journal:r.Controller.Journal,chains:capabilityRetiredChains(*cur)}
				for i:=0;i<5;i++{
					done,err:=capabilitySimCleanupWithEvidence(ctx,r,clean,capabilitySimFingerprint(t,r),true,confirm)
					if err!=nil||done!=(i==4){t.Fatalf("cleanup %d: %t / %v",i,done,err)}
				}
				cur,err=r.Controller.Journal.LoadCapability();if err!=nil||cur==nil{t.Fatal(err)}
				if checked<=9{t.Fatal("missing per-effect retirement audit")}
				fp,ind,now:=evidence(*cur,side)
				l,err:=runlock.Acquire(r.Controller.LockPath);if err!=nil{t.Fatal(err)}
				err=clearCompletedCapabilityJournalLocked(ctx,r,fp,audit,"1.1.1.1","2606:4700:4700::1111",ind,func()int64{return now},10,nil)
				releaseErr:=l.Release()
				if err!=nil||releaseErr!=nil{t.Fatal("actual clear",err,releaseErr)}
				if _,err=os.Lstat(r.Controller.Journal.Path);!os.IsNotExist(err){t.Fatal("journal remains",err)}
				raw,err=os.ReadFile(r.Committed.Path);if err!=nil||!bytes.Equal(raw,want){t.Fatal("wrong final committed bytes",err)}
				if err=capabilitySimUnchanged(j,f.capabilityKernelFake,"192.0.2.11","02:00:00:00:00:11");err!=nil{t.Fatal("unaffected device changed",err)}
			})
		}
	}
}
