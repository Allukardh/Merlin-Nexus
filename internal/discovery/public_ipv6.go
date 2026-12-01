package discovery

import (
	"net/netip"
	"strings"
)

func wireGuardPath(name string)bool{
	return len(name)==4&&strings.HasPrefix(name,"wgc")&&name[3]>='1'&&name[3]<='5'
}

// PolicyCoverage answers whether discovery established the coverage needed
// by the existing public-unicast VPN policy. It does not promote public
// coverage into full-default coverage, nor allow it for native WAN.
func(r Routes)PolicyCoverage()bool{
	return r.ReadOK&&(r.Coverage||r.PublicIPv6Coverage&&wireGuardPath(r.Interface))
}

// publicIPv6TunnelCoverage recognizes the observed Merlin split of
// 2000::/3 (or its unsplit equivalent). This narrow structural contract
// is deliberately not a generic FIB evaluator. Every observed row must
// have an unambiguous direct device and simple recognized syntax; every
// row intersecting the policy space must select the requested WGC.
// A single ::/1 is still not an accepted split-default or public pattern.
func publicIPv6TunnelCoverage(raw,iface string)bool{
	if !wireGuardPath(iface)||len(raw)==0||len(raw)>2<<20{return false}
	public:=netip.MustParsePrefix("2000::/3")
	seen:=map[netip.Prefix]bool{}
	left,right,whole:=false,false,false
	for _,line:=range strings.Split(raw,"\n"){
		f:=strings.Fields(line);if len(f)==0{continue}
		var p netip.Prefix
		if f[0]=="default"{p=netip.MustParsePrefix("::/0")}else if v,err:=netip.ParsePrefix(f[0]);err==nil{p=v}else{
			v,err:=netip.ParseAddr(f[0]);if err!=nil||v.Zone()!=""{return false}
			p=netip.PrefixFrom(v,128)
		}
		if !p.IsValid()||!p.Addr().Is6()||p.Addr().Is4In6()||p!=p.Masked()||seen[p]{return false}
		seen[p]=true
		dev:=""
		attrs:=map[string]bool{}
		for i:=1;i<len(f);i+=2{
			if i+1>=len(f)||attrs[f[i]]{return false}
			attrs[f[i]]=true
			switch f[i]{
			case "dev":dev=f[i+1]
			case "metric","pref","proto","scope","src":
			default:return false
			}
		}
		if dev==""{return false}
		if !p.Overlaps(public){continue}
		if dev!=iface{return false}
		switch p.String(){
		case "2000::/3":whole=true
		case "2000::/4":left=true
		case "3000::/4":right=true
		}
	}
	return whole||left&&right
}
