package routing

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Allukardh/Merlin-Nexus/internal/inventory"
	"github.com/Allukardh/Merlin-Nexus/internal/ipv6"
)

type KernelProjection struct {
	IPv4Overrides map[string]string `json:"ipv4_overrides"`
	IPv4ExpectedEgress map[string]string `json:"ipv4_expected_egress"`
	IPv6Targets []ipv6.Target `json:"ipv6_targets"`
	ApplyEnabled bool `json:"apply_enabled"`
}

var nativeIface = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)
func validWANInterface(name string) bool {
	return nativeIface.MatchString(name) && name!="br0" && !strings.HasPrefix(name,"wgc") && !strings.HasPrefix(name,"tun")
}

// Project derives both families from the SAME decision. It is a dry-run
// projection, not evidence of live policy, ownership, or routing-table safety.
func Project(plan Plan, wan4, wan6 string) (KernelProjection,error) {
	out:=KernelProjection{IPv4Overrides:map[string]string{},IPv4ExpectedEgress:map[string]string{}}
	var hosts []inventory.Host
	for _, d:=range plan.Devices {
		dest:=d.Decision.Destination
		if !d.Decision.Verified || !validPath(dest) || !validPath(d.Base) || d.Base=="wan" || d.IPv4Target!=dest || d.IPv6Target!=dest {
			return KernelProjection{},fmt.Errorf("unverified or inconsistent unified decision for %s",d.IP)
		}
		if _,exists:=out.IPv4ExpectedEgress[d.IP];exists { return KernelProjection{},fmt.Errorf("duplicate IP") }
		table,egress:=dest,dest
		if dest=="wan" {
			if !validWANInterface(wan4) || !validWANInterface(wan6) { return KernelProjection{},fmt.Errorf("both WAN interfaces required") }
			table,egress="main",wan4
		}
		if dest!=d.Base { out.IPv4Overrides[d.IP]=table }
		out.IPv4ExpectedEgress[d.IP]=egress
		hosts=append(hosts,inventory.Host{IPv4:d.IP,MAC:d.MAC,Interface:dest})
	}
	targets,err:=ipv6.BuildEffectiveTargets(hosts,wan6)
	if err!=nil { return KernelProjection{},err }
	out.IPv6Targets=targets
	return out,nil
}
