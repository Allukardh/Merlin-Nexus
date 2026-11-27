// Package routeverify builds read-only forwarded-route simulations.
// It cannot by itself prove packet delivery, NAT, marks actually applied
// to packets, DNS or native firewall acceptance.
package routeverify

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/Allukardh/Merlin-Nexus/internal/routing"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

var global6=netip.MustParsePrefix("2000::/3")
var iface=regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)

type Neighbor struct{
	Address string `json:"address"`
	MAC string `json:"mac"`
	State string `json:"state"`
}
func normalizedMAC(s string)(string,error){
	m,err:=net.ParseMAC(s)
	if err!=nil||len(m)!=6{return "",fmt.Errorf("invalid MAC %q",s)}
	return strings.ToUpper(m.String()),nil
}

// Neighbors accepts only known usable NUD states and global-unicast
// addresses. Missing/failed entries mean unknown identity, never WAN.
func Neighbors(raw,lan string)([]Neighbor,error){
	var out []Neighbor
	seen:=map[string]string{}
	for _,line:=range strings.Split(raw,"\n"){
		f:=strings.Fields(line);if len(f)==0{continue}
		ip,err:=netip.ParseAddr(f[0]);if err!=nil{return nil,fmt.Errorf("invalid neighbor row")}
		if !global6.Contains(ip)||ip.Zone()!=""{continue}
		var mac,dev,state string
		for i:=1;i<len(f);i++{
			switch f[i]{
			case "dev","lladdr":
				k:=f[i];if i+1>=len(f){return nil,fmt.Errorf("incomplete neighbor row")}
				i++
				if k=="dev"{if dev!=""{return nil,fmt.Errorf("duplicate neighbor device")};dev=f[i]}else{if mac!=""{return nil,fmt.Errorf("duplicate neighbor MAC")};mac=f[i]}
			case "REACHABLE","STALE","DELAY","PROBE","PERMANENT","NOARP","FAILED","INCOMPLETE":
				if state!=""{return nil,fmt.Errorf("ambiguous neighbor state")};state=f[i]
			case "router","extern_learn","managed","offload","extern_valid":
			default:return nil,fmt.Errorf("unsupported neighbor token %q",f[i])
			}
		}
		if dev!=""&&dev!=lan{return nil,fmt.Errorf("neighbor outside requested LAN")}
		if state!="REACHABLE"&&state!="STALE"&&state!="DELAY"&&state!="PROBE"&&state!="PERMANENT"{continue}
		mac,err=normalizedMAC(mac);if err!=nil{return nil,err}
		addr:=ip.String()
		if old,ok:=seen[addr];ok{
			if old!=mac{return nil,fmt.Errorf("conflicting IPv6 neighbor identity")}
			continue
		}
		seen[addr]=mac
		out=append(out,Neighbor{Address:addr,MAC:mac,State:state})
	}
	sort.Slice(out,func(i,j int)bool{return out[i].Address<out[j].Address})
	return out,nil
}
type Evidence struct{
	Source string `json:"source"`
	Target string `json:"target"`
	ExpectedEgress string `json:"expected_egress"`
	ObservedEgress string `json:"observed_egress,omitempty"`
	ObservedTable string `json:"observed_table,omitempty"`
	Verified bool `json:"verified"`
	Issue string `json:"issue,omitempty"`
}
type DeviceEvidence struct{
	IP string `json:"ipv4"`
	MAC string `json:"mac"`
	Destination string `json:"destination"`
	IPv4 Evidence `json:"ipv4_route"`
	IPv6 []Evidence `json:"ipv6_routes"`
	Complete bool `json:"complete"`
	Issue string `json:"issue,omitempty"`
}
type Result struct{
	Devices []DeviceEvidence `json:"devices"`
	Complete bool `json:"complete"`
	ApplyEnabled bool `json:"apply_enabled"`
}

func parseRoute(raw string)(dev,table string,err error){
	f:=strings.Fields(raw)
	if len(f)==0{return "","",fmt.Errorf("empty route response")}
	for _,v:=range f{
		switch v{case "unreachable","blackhole","prohibit","throw","nexthop":return "","",fmt.Errorf("non-forwardable or ambiguous route")}
	}
	for i:=0;i<len(f);i++{
		switch f[i]{
		case "dev","table":
			k:=f[i];if i+1>=len(f){return "","",fmt.Errorf("incomplete route output")};i++
			if k=="dev"{if dev!=""{return "","",fmt.Errorf("multiple route interfaces")};dev=f[i]}else{if table!=""{return "","",fmt.Errorf("multiple route tables")};table=f[i]}
		}
	}
	if !iface.MatchString(dev){return "","",fmt.Errorf("route interface absent")}
	return dev,table,nil
}
func check(ctx context.Context,r systemio.Runner,f,lan,src,target,egress,dest string,mark int)Evidence{
	out:=Evidence{Source:src,Target:target,ExpectedEgress:egress}
	args:=[]string{f,"route","get",target,"from",src,"iif",lan}
	if f=="-6"{args=append(args,"mark",fmt.Sprintf("0x%x",mark))}
	raw,err:=r.Run(ctx,"ip",args...)
	if err!=nil{out.Issue=err.Error();return out}
	out.ObservedEgress,out.ObservedTable,err=parseRoute(raw)
	if err!=nil{out.Issue=err.Error();return out}
	if out.ObservedEgress!=egress{out.Issue="unexpected egress";return out}
	// Some iproute versions omit the main table. For VPN destinations
	// require explicit table identity rather than guessing from interface.
	if dest=="wan"{
		if out.ObservedTable!=""&&out.ObservedTable!="main"&&out.ObservedTable!="254"{out.Issue="unexpected WAN lookup table";return out}
	}else if out.ObservedTable!=dest{out.Issue="VPN table not independently established";return out}
	out.Verified=true
	return out
}

// Verify simulates forwarding for each exact selected IPv4 identity and
// every currently known global IPv6 address of that MAC. No ping, DNS,
// packet writes or policy changes. Neighbor cache is evidence, not inventory.
func Verify(ctx context.Context,r systemio.Runner,p routing.KernelProjection,lan,target4,target6 string)(Result,error){
	out:=Result{Complete:true}
	if r==nil||!iface.MatchString(lan){return out,fmt.Errorf("invalid runner/LAN")}
	a,e:=netip.ParseAddr(target4)
	z,e2:=netip.ParseAddr(target6)
	if e!=nil||e2!=nil||!a.Is4()||!a.IsGlobalUnicast()||a.IsPrivate()||!global6.Contains(z){return out,fmt.Errorf("literal external probe targets required")}
	if len(p.IPv6Targets)!=len(p.IPv4ExpectedEgress){return out,fmt.Errorf("unpaired family policies")}
	if len(p.IPv6Targets)==0{return out,nil}
	raw,err:=r.Run(ctx,"ip","-6","neigh","show","dev",lan)
	if err!=nil{return Result{},err}
	neighbors,err:=Neighbors(raw,lan);if err!=nil{return Result{},err}
	byMAC:=map[string][]string{}
	for _,n:=range neighbors{byMAC[n.MAC]=append(byMAC[n.MAC],n.Address)}
	seenMAC,seenIP:=map[string]bool{},map[string]bool{}
	for _,d:=range p.IPv6Targets{
		mac,err:=normalizedMAC(d.MAC)
		ip,ipErr:=netip.ParseAddr(d.IPv4)
		v4,ok:=p.IPv4ExpectedEgress[d.IPv4]
		if err!=nil||ipErr!=nil||!ip.Is4()||ip.String()!=d.IPv4||!ok||seenMAC[mac]||seenIP[d.IPv4]||
			!iface.MatchString(v4)||!iface.MatchString(d.Egress)||d.Mark<=0{return Result{},fmt.Errorf("invalid projection identity")}
		seenMAC[mac],seenIP[d.IPv4]=true,true
		ev:=DeviceEvidence{IP:d.IPv4,MAC:mac,Destination:d.Destination}
		ev.IPv4=check(ctx,r,"-4",lan,d.IPv4,a.String(),v4,d.Destination,0)
		ev.Complete=ev.IPv4.Verified
		if len(byMAC[mac])==0{ev.Complete=false;ev.Issue="no usable global IPv6 neighbor for this MAC"}
		for _,src:=range byMAC[mac]{
			x:=check(ctx,r,"-6",lan,src,z.String(),d.Egress,d.Destination,d.Mark)
			ev.IPv6=append(ev.IPv6,x);ev.Complete=ev.Complete&&x.Verified
		}
		out.Devices=append(out.Devices,ev)
		out.Complete=out.Complete&&ev.Complete
	}
	if ctx.Err()!=nil{return out,ctx.Err()}
	return out,nil
}

// VerifyNativeIPv4 checks the effective forwarded path of a device whose
// native exact source rule is expected to be authoritative. The caller
// must separately inspect the ledger; this does not prove IPv6 or packets.
func VerifyNativeIPv4(ctx context.Context,r systemio.Runner,lan,src,target,base string)error{
 a,e:=netip.ParseAddr(src);b,e2:=netip.ParseAddr(target)
 if r==nil||!iface.MatchString(lan)||e!=nil||e2!=nil||!a.Is4()||!b.Is4()||!b.IsGlobalUnicast()||b.IsPrivate()||len(base)!=4||!strings.HasPrefix(base,"wgc")||base[3]<'1'||base[3]>'5'{return fmt.Errorf("invalid native IPv4 verification scope")}
 v:=check(ctx,r,"-4",lan,a.String(),b.String(),base,base,0)
 if !v.Verified{return fmt.Errorf("native IPv4 path not verified for %s: %s",src,v.Issue)}
 return nil
}

// VerifyNativeMain simulates mark-zero forwarding after relinquishing a
// managed identity. Only the narrow native main-table return is accepted.
// No claim of packet marks, conntrack, firewall acceptance or reachability.
func VerifyNativeMain(ctx context.Context,r systemio.Runner,lan,src,mac,target4,target6,wan4,wan6 string)error{
 a,e:=netip.ParseAddr(src);b,e2:=netip.ParseAddr(target4);z,e3:=netip.ParseAddr(target6)
 if r==nil||!iface.MatchString(lan)||e!=nil||e2!=nil||e3!=nil||!a.Is4()||!b.Is4()||!b.IsGlobalUnicast()||b.IsPrivate()||!global6.Contains(z){return fmt.Errorf("invalid native main scope")}
 for _,v:=range []string{wan4,wan6}{if !iface.MatchString(v)||v==lan||strings.HasPrefix(v,"wgc")||strings.HasPrefix(v,"tun"){return fmt.Errorf("invalid native main egress")}}
 m,e:=normalizedMAC(mac);if e!=nil{return e}
 raw,e:=r.Run(ctx,"ip","-6","neigh","show","dev",lan);if e!=nil{return e}
 ns,e:=Neighbors(raw,lan);if e!=nil{return e}
 if v:=check(ctx,r,"-4",lan,a.String(),b.String(),wan4,"wan",0);!v.Verified{return fmt.Errorf("native IPv4 main lookup: %s",v.Issue)}
 count:=0
 for _,n:=range ns{if n.MAC!=m{continue};count++;if v:=check(ctx,r,"-6",lan,n.Address,z.String(),wan6,"wan",0);!v.Verified{return fmt.Errorf("native IPv6 main lookup: %s",v.Issue)}}
 if count==0{return fmt.Errorf("no usable native IPv6 neighbor")}
 return ctx.Err()
}
