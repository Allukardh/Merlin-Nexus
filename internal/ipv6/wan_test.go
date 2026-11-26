package ipv6

import (
	"context"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/inventory"
)

func TestEffectiveWANAndReturnToVPN(t *testing.T) {
	r:=newMockRouter()
	e:=DefaultEngine(r)
	ctx:=context.Background()
	host:=inventory.Host{IPv4:"192.0.2.43",MAC:"02:00:00:00:00:43",Interface:"wgc1"}
	vpn,err:=BuildEffectiveTargets([]inventory.Host{host},"ppp0")
	if err!=nil {t.Fatal(err)}
	if err=e.Apply(ctx,vpn);err!=nil {t.Fatal(err)}
	host.Interface="wan"
	if _,err=BuildEffectiveTargets([]inventory.Host{host},"");err==nil {t.Fatal("WAN without interface accepted")}
	wan,err:=BuildEffectiveTargets([]inventory.Host{host},"ppp0")
	if err!=nil {t.Fatal(err)}
	if err=e.Apply(ctx,wan);err!=nil {t.Fatal(err)}
	if len(r.rules)!=1 || r.rules[12106]!="from all fwmark 0x60000/0xf0000 lookup main" {t.Fatalf("rules=%v",r.rules)}
	guard:=strings.Join(r.chains["filter"]["NX6FB"]," ")
	if !strings.Contains(guard,"! -o ppp0 -j DROP"){t.Fatal(guard)}
	if err=e.Apply(ctx,vpn);err!=nil {t.Fatal(err)}
	if len(r.rules)!=1 || r.rules[12101]=="" {t.Fatalf("rules=%v",r.rules)}
}
func TestLegacyJumpRefused(t *testing.T){
	r:=newMockRouter()
	r.chains["filter"]["FORWARD"]=append(r.chains["filter"]["FORWARD"],"-A FORWARD -j MWG6FA")
	e:=DefaultEngine(r)
	if err:=e.Apply(context.Background(),nil);err==nil {t.Fatal("legacy ownership accepted")}
	if len(r.rules)!=0 {t.Fatal("mutated rules")}
}
func TestWANPriorityForeignSelectorsRefused(t *testing.T){
	r:=newMockRouter()
	r.rules[12106]="from all fwmark 0x60000/0xf0000 lookup main suppress_prefixlength 0"
	if err:=DefaultEngine(r).Apply(context.Background(),nil);err==nil {t.Fatal("foreign selector accepted")}
}
