// Package firewall builds detached chain specifications from a unified
// routing projection. It performs no kernel writes.
package firewall

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/Allukardh/Merlin-Nexus/internal/ipv6"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
)

type Chain struct {
	Binary string `json:"binary"`
	Table string `json:"table"`
	Parent string `json:"parent"`
	Name string `json:"name"`
	Rules [][]string `json:"rules"`
}

type Plan struct {
	Slot string `json:"slot"`
	Final []Chain `json:"final"`
	Temporary []Chain `json:"temporary"`
	AffectedMACs []string `json:"affected_macs"`
}

// LAN prefixes must be verified directly connected on the named LAN by
// the caller. They are not a device inventory or an arbitrary bypass list.
type LAN struct {
	Interface string
	Local4 []string
	Local6 []string
}

type policy struct{ IP,MAC,V4,V6,Destination,Override string; Mark int; Contain6 bool }

var ifacePattern=regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)
func parseProjection(p routing.KernelProjection)(map[string]policy,error){
	out:=map[string]policy{}
	ips:=map[string]bool{}
	for _,t:=range p.IPv6Targets{
		ip,ie:=netip.ParseAddr(t.IPv4)
		mac,me:=net.ParseMAC(t.MAC)
		v4,ok:=p.IPv4ExpectedEgress[t.IPv4]
		if ie!=nil || !ip.Is4() || ip.String()!=t.IPv4 || me!=nil || len(mac)!=6 || !ok ||
			!ifacePattern.MatchString(v4) || !ifacePattern.MatchString(t.Egress) || ips[t.IPv4]{
			return nil,fmt.Errorf("invalid device projection")
		}
		m:=strings.ToUpper(mac.String())
		if _,ok=out[m];ok{return nil,fmt.Errorf("duplicate MAC")}
		n:=0
		if t.Destination=="wan"{n=6}else if len(t.Destination)==4 && strings.HasPrefix(t.Destination,"wgc") && t.Destination[3]>='1' && t.Destination[3]<='5'{n=int(t.Destination[3]-'0')}
		if n==0 || t.Priority!=12100+n || t.Mark!=n*0x10000 || (n!=6 && (v4!=t.Destination || t.Egress!=t.Destination)) || (n==6 && (strings.HasPrefix(v4,"wgc") || strings.HasPrefix(t.Egress,"wgc") || strings.HasPrefix(v4,"tun") || strings.HasPrefix(t.Egress,"tun") || v4=="br0" || t.Egress=="br0")){
			return nil,fmt.Errorf("invalid effective destination for %s",t.IPv4)
		}
		override,hasOverride:=p.IPv4Overrides[t.IPv4]
		want:=t.Destination;if want=="wan"{want="main"}
		if hasOverride&&override!=want{return nil,fmt.Errorf("inconsistent IPv4 override for %s",t.IPv4)}
		ips[t.IPv4]=true
		out[m]=policy{IP:t.IPv4,MAC:m,V4:v4,V6:t.Egress,Destination:t.Destination,Override:override,Mark:t.Mark}
	}
	for ip:=range p.IPv4Overrides{if !ips[ip]{return nil,fmt.Errorf("orphan IPv4 override %s",ip)}}
	if len(ips)!=len(p.IPv4ExpectedEgress){return nil,fmt.Errorf("unpaired IPv4 egress")}
	return out,nil
}
func prefixes(raw []string,v4 bool)([]string,error){
	seen:=map[string]bool{}
	var out []string
	for _,s:=range raw{
		p,e:=netip.ParsePrefix(s)
		// Reject default/broad exceptions and noncanonical input. The
		// live discovery gate still must establish local link ownership.
		if e!=nil || p.Addr().Is4()!=v4 || p.Addr().Is4In6() || p!=p.Masked() ||
			(v4 && p.Bits()<8) || (!v4 && p.Bits()<32) || seen[p.String()]{
			return nil,fmt.Errorf("invalid/duplicate connected prefix %q",s)
		}
		seen[p.String()]=true;out=append(out,p.String())
	}
	sort.Strings(out)
	return out,nil
}
func macs(m map[string]policy)[]string{
	out:=make([]string,0,len(m));for k:=range m{out=append(out,k)};sort.Strings(out);return out
}
func with(base []string,tail ...string)[]string{
	out:=append([]string(nil),base...)
	return append(out,tail...)
}

// Build prepares only specifications, never activates a chain. Guard
// rules match selected MACs entering the known LAN. IPv4 local unicast
// exceptions require both the connected prefix and LAN output; IPv6
// marks exempt verified connected prefixes and scope to global unicast.
func Build(old,next routing.KernelProjection,lan LAN,slot string)(Plan,error){
	out:=Plan{Slot:slot}
	if slot!="A" && slot!="B"{return out,fmt.Errorf("invalid shadow slot")}
	if !ifacePattern.MatchString(lan.Interface){return out,fmt.Errorf("invalid LAN interface")}
	l4,err:=prefixes(lan.Local4,true);if err!=nil{return out,err}
	l6,err:=prefixes(lan.Local6,false);if err!=nil{return out,err}
	before,err:=parseProjection(old);if err!=nil{return out,err}
	after,err:=parseProjection(next);if err!=nil{return out,err}
	return buildPolicyPlan(before,after,lan,l4,l6,slot)
}

func buildPolicyPlan(before,after map[string]policy,lan LAN,l4,l6 []string,slot string)(Plan,error){
	out:=Plan{Slot:slot}
	for _,p:=range after{if p.V4==lan.Interface || p.V6==lan.Interface{return out,fmt.Errorf("LAN cannot be external egress")}}
	for _,p:=range before{if p.V4==lan.Interface || p.V6==lan.Interface{return out,fmt.Errorf("LAN cannot be external egress")}}
	f4:=Chain{Binary:"iptables",Table:"filter",Parent:"FORWARD",Name:"NX4F"+slot}
	f6:=Chain{Binary:"ip6tables",Table:"filter",Parent:"FORWARD",Name:"NX6F"+slot}
	m6:=Chain{Binary:"ip6tables",Table:"mangle",Parent:"PREROUTING",Name:"NX6M"+slot}
	t4:=Chain{Binary:"iptables",Table:"filter",Parent:"FORWARD",Name:"NX4TX"}
	t6:=Chain{Binary:"ip6tables",Table:"filter",Parent:"FORWARD",Name:"NX6TX"}
	// RETURN is only from our child chain, so native firewall still decides.
	guard:=func(c *Chain,mac string,v4 bool,egress string,temporary,contain6 bool){
		b:=[]string{"-i",lan.Interface,"-m","mac","--mac-source",mac}
		local:=l6
		if v4{local=l4}
		for _,prefix:=range local{
			c.Rules=append(c.Rules,with(b,"-d",prefix,"-o",lan.Interface,"-j","RETURN"))
		}
		if v4{
			for _,prefix:=range []string{"224.0.0.0/4","255.255.255.255/32"}{
				c.Rules=append(c.Rules,with(b,"-d",prefix,"-j","RETURN"))
			}
		}else if !contain6{b=with(b,"-d",ipv6.GlobalIPv6)}
		if !temporary&&!contain6{b=with(b,"!","-o",egress)}
		c.Rules=append(c.Rules,with(b,"-j","DROP"))
	}
	for _,mac:=range macs(after){
		p:=after[mac]
		guard(&f4,mac,true,p.V4,false,false)
		guard(&f6,mac,false,p.V6,false,p.Contain6)
		if p.Contain6{continue}
		b:=[]string{"-i",lan.Interface,"-m","mac","--mac-source",mac}
		for _,prefix:=range l6{m6.Rules=append(m6.Rules,with(b,"-d",prefix,"-j","RETURN"))}
		m6.Rules=append(m6.Rules,with(b,"-d",ipv6.GlobalIPv6,"-j","MARK","--set-xmark",fmt.Sprintf("0x%x/0x%x",p.Mark,ipv6.MarkMask)))
	}
	union:=map[string]policy{}
	for k,v:=range before{union[k]=v};for k,v:=range after{union[k]=v}
	for _,mac:=range macs(union){
		if before[mac]==after[mac]{continue}
		out.AffectedMACs=append(out.AffectedMACs,mac)
		guard(&t4,mac,true,"",true,false)
		guard(&t6,mac,false,"",true,before[mac].Contain6||after[mac].Contain6)
	}
	out.Final=[]Chain{f4,f6,m6}
	out.Temporary=[]Chain{t4,t6}
	return out,nil
}
