package routeverify

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/Allukardh/Merlin-Nexus/internal/routing"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// CapabilityRouteEvidence distinguishes required routing checks from
// containment. No route lookup, including failure, proves packet blocking.
type CapabilityRouteEvidence struct {
	Device DeviceEvidence
	IPv6Capability routing.IPv6Capability
	ContainmentProofRequired bool
}

// CapabilityRouteResult is a diagnostic result, never an admission receipt.
// RouteChecksComplete covers only the required effective route simulations;
// even dual-stack requires independent packet/path and firewall evidence.
type CapabilityRouteResult struct {
	Devices []CapabilityRouteEvidence
	RouteChecksComplete bool
}

// VerifyCapabilities uses the existing read-only route lookup and neighbor
// grammar for canonical managed policies, without synthesizing targets for
// contained IPv6 or constructing a partial legacy KernelProjection.
func VerifyCapabilities(ctx context.Context,r systemio.Runner,p routing.CapabilityProjection,lan,target4,target6 string)(CapabilityRouteResult,error){
	var out CapabilityRouteResult
	if r==nil||lan!="br0" { return out,fmt.Errorf("invalid capability verification scope") }
	if err:=ctx.Err();err!=nil { return out,err }
	c,err:=p.Components()
	if err!=nil { return out,err }
	if len(c.Managed)==0 { return out,fmt.Errorf("empty managed scope") }
	a,err:=netip.ParseAddr(target4)
	if err!=nil||!a.Is4()||!a.IsGlobalUnicast()||a.IsPrivate() { return out,fmt.Errorf("literal external IPv4 target required") }
	var z netip.Addr
	byMAC:=map[string][]string{}
	marks:=map[string]int{}
	if len(c.RoutedIPv6)>0 {
		z,err=netip.ParseAddr(target6)
		if err!=nil||!global6.Contains(z)||z.Zone()!="" { return out,fmt.Errorf("literal external IPv6 target required") }
		raw,err:=r.Run(ctx,"ip","-6","neigh","show","dev",lan)
		if err!=nil { return out,err }
		ns,err:=Neighbors(raw,lan)
		if err!=nil { return out,err }
		for _,n:=range ns { byMAC[n.MAC]=append(byMAC[n.MAC],n.Address) }
		for _,t:=range c.RoutedIPv6 { marks[t.IPv4]=t.Mark }
	}
	out.RouteChecksComplete=true
	for _,v:=range c.Managed {
		if err:=ctx.Err();err!=nil { return CapabilityRouteResult{},err }
		d:=DeviceEvidence{IP:v.IP,MAC:v.MAC,Destination:v.Destination}
		d.IPv4=check(ctx,r,"-4",lan,v.IP,a.String(),v.IPv4Egress,v.Destination,0)
		d.Complete=d.IPv4.Verified
		contained:=v.IPv6==routing.IPv6Contain
		if !contained {
			if marks[v.IP]<=0 { return CapabilityRouteResult{},fmt.Errorf("missing routed IPv6 mark") }
			if len(byMAC[v.MAC])==0 { d.Complete=false;d.Issue="no usable global IPv6 neighbor for this MAC" }
			for _,src:=range byMAC[v.MAC] {
				if err:=ctx.Err();err!=nil { return CapabilityRouteResult{},err }
				x:=check(ctx,r,"-6",lan,src,z.String(),v.IPv6Egress,v.Destination,marks[v.IP])
				d.IPv6=append(d.IPv6,x)
				d.Complete=d.Complete&&x.Verified
			}
		}
		out.RouteChecksComplete=out.RouteChecksComplete&&d.Complete
		out.Devices=append(out.Devices,CapabilityRouteEvidence{Device:d,IPv6Capability:v.IPv6,ContainmentProofRequired:contained})
	}
	if err:=ctx.Err();err!=nil { return CapabilityRouteResult{},err }
	return out,nil
}
