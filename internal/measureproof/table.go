// Package measureproof describes offline measurement evidence, never routing
// eligibility. It intentionally has no native runner, socket or policy writer.
package measureproof

import (
	"net/netip"
	"strconv"
	"strings"
)

type TableStatus string

const (
	TableUnknown TableStatus = "unknown"
	TableNoMatch TableStatus = "no_match"
	TableBlocked TableStatus = "negative_route"
	TableOtherDevice TableStatus = "other_device"
	TableCandidate TableStatus = "candidate"
)

type TableEvidence struct {
	Status TableStatus
	Prefix netip.Prefix
}

var publicV6 = netip.MustParsePrefix("2000::/3")

func publicTarget(a netip.Addr) bool {
	return a.Is6() && !a.Is4In6() && a.Zone()=="" && publicV6.Contains(a) && a.IsGlobalUnicast() && !a.IsPrivate()
}

func knownInterface(s string) bool {
	switch s {
	case "ppp0","wgc1","wgc2","wgc3","wgc4","wgc5":
		return true
	}
	return false
}

func routePrefix(s string)(netip.Prefix,bool){
	if s=="default" {return netip.PrefixFrom(netip.IPv6Unspecified(),0),true}
	if p,e:=netip.ParsePrefix(s);e==nil {
		return p,p.Addr().Is6()&&!p.Addr().Is4In6()&&p==p.Masked()
	}
	a,e:=netip.ParseAddr(s)
	if e!=nil||!a.Is6()||a.Is4In6()||a.Zone()!="" {return netip.Prefix{},false}
	return netip.PrefixFrom(a,128),true
}

// TargetTable assesses the longest matching destination prefix in a
// successfully read IPv6 table. Equal-length alternatives, source selectors,
// multipath, unsupported attributes and malformed input remain unknown.
// Candidate is not a kernel lookup, packet proof, or full-default coverage.
func TargetTable(raw string, readOK bool, iface string, target netip.Addr) TableEvidence {
	unknown:=TableEvidence{Status:TableUnknown}
	if !readOK||!knownInterface(iface)||!publicTarget(target)||len(raw)>2<<20{return unknown}
	best:=-1
	var winning TableEvidence
	ties:=0
	for _,line:=range strings.Split(raw,"\n"){
		f:=strings.Fields(line)
		if len(f)==0{continue}
		kind:="unicast"
		switch f[0]{
		case "unicast","unreachable","blackhole","prohibit","throw","local","broadcast","multicast","anycast","nat":
			kind=f[0];f=f[1:]
		}
		if len(f)==0{return unknown}
		p,ok:=routePrefix(f[0])
		if !ok{return unknown}
		if !p.Contains(target)||p.Bits()<best{continue}
		if p.Bits()==best{ties++;continue}
		best=p.Bits();ties=1
		winning=TableEvidence{Status:rowStatus(kind,f[1:],iface),Prefix:p}
	}
	if best<0{return TableEvidence{Status:TableNoMatch}}
	if ties!=1{return unknown}
	return winning
}

// Strict grammar for native single-next-hop routes. Do not try to emulate
// metric selection, source-specific routing, policy rules or FIB state.
func rowStatus(kind string, f []string, iface string) TableStatus {
	seen:=map[string]bool{}
	dev:=""
	for i:=0;i<len(f);i++ {
		k:=f[i]
		if seen[k]{return TableUnknown}
		seen[k]=true
		switch k {
		case "dev","via","proto","metric","pref","scope","src","expires","mtu","table":
			if i+1>=len(f){return TableUnknown}
			i++;v:=f[i]
			switch k {
			case "dev":
				if !validDevice(v){return TableUnknown}
				dev=v
			case "via","src":
				a,e:=netip.ParseAddr(v)
				if e!=nil||!a.Is6()||a.Is4In6()||a.Zone()!=""{return TableUnknown}
			case "metric","mtu":
				if _,e:=strconv.ParseUint(v,10,32);e!=nil{return TableUnknown}
			case "expires":
				// Expiring routes require a live FIB lookup; don't claim a candidate.
				return TableUnknown
			case "pref":
				if v!="low"&&v!="medium"&&v!="high"{return TableUnknown}
			case "proto","scope","table":
				if !validDevice(v){return TableUnknown}
			}
		case "onlink":
		default:
			// Includes from, nexthop, linkdown, dead, nhid, encap and unknown syntax.
			return TableUnknown
		}
	}
	switch kind {
	case "unreachable","blackhole","prohibit","throw":
		return TableBlocked
	case "unicast":
		if dev==""{return TableUnknown}
		if dev!=iface{return TableOtherDevice}
		return TableCandidate
	default:
		return TableUnknown
	}
}

func validDevice(s string)bool{
	if len(s)==0||len(s)>15{return false}
	for _,c:=range s {
		if !(c>='a'&&c<='z'||c>='A'&&c<='Z'||c>='0'&&c<='9'||strings.ContainsRune("_.:-",c)){return false}
	}
	return true
}
