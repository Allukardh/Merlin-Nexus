package ipv6

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Allukardh/Merlin-Nexus/internal/inventory"
)

const (
	MarkMask      = 0xf0000
	FirstPriority = 12101
	LastPriority  = 12106
	GlobalIPv6    = "2000::/3"
)

var ifacePattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)

type Target struct {
	IPv4        string
	MAC         string
	Destination string
	Egress      string
	Priority    int
	Mark        int
}

func policyIdentity(pref int) (destination, table string, mark int) {
	n := pref-12100
	if n==6 { return "wan", "main", 0x60000 }
	name := fmt.Sprintf("wgc%d", n)
	return name, name, n*0x10000
}

// BuildTargets preserves the MWG6 VPN-only reference entry point.
func BuildTargets(hosts []inventory.Host) ([]Target, error) {
	return BuildEffectiveTargets(hosts, "")
}

// BuildEffectiveTargets consumes effective destinations, not VPN Director base
// intent. WAN requires an explicitly discovered native IPv6 egress.
func BuildEffectiveTargets(hosts []inventory.Host, wanIface string) ([]Target, error) {
	targets := make([]Target, 0, len(hosts))
	usedMAC, usedIP := map[string]bool{}, map[string]bool{}
	for _, h := range hosts {
		ip, ipErr := netip.ParseAddr(h.IPv4)
		mac, macErr := net.ParseMAC(h.MAC)
		if ipErr!=nil || !ip.Is4() || ip.String()!=h.IPv4 || macErr!=nil || len(mac)!=6 ||
			usedMAC[mac.String()] || usedIP[h.IPv4] {
			return nil, fmt.Errorf("invalid or duplicate device identity %q", h.IPv4)
		}
		usedMAC[mac.String()], usedIP[h.IPv4] = true, true
		dest, egress, n := h.Interface, h.Interface, 0
		if dest=="wan" {
			if !ifacePattern.MatchString(wanIface) || wanIface=="br0" || strings.HasPrefix(wanIface,"wgc") || strings.HasPrefix(wanIface,"tun") {
				return nil, fmt.Errorf("verified native WAN IPv6 interface required")
			}
			n, egress = 6, wanIface
		} else {
			if len(dest)!=4 || !strings.HasPrefix(dest,"wgc") {
				return nil, fmt.Errorf("unsupported destination %q",dest)
			}
			var err error
			n,err=strconv.Atoi(dest[3:])
			if err!=nil || n<1 || n>5 { return nil,fmt.Errorf("invalid WireGuard instance %q",dest) }
		}
		targets=append(targets,Target{IPv4:h.IPv4, MAC:strings.ToUpper(mac.String()), Destination:dest, Egress:egress, Priority:12100+n, Mark:n*0x10000})
	}
	sort.Slice(targets,func(i,j int)bool{return targets[i].IPv4<targets[j].IPv4})
	return targets,nil
}
func (t Target) MarkString() string { return fmt.Sprintf("0x%x/0x%x",t.Mark,MarkMask) }
func (t Target) PolicyArgs() []string {
	_,table,_:=policyIdentity(t.Priority)
	return []string{"-6","rule","add","pref",strconv.Itoa(t.Priority),"fwmark",t.MarkString(),"lookup",table}
}
func (t Target) GuardArgs(chain,lan string) []string {
	return []string{"-t","filter","-A",chain,"-i",lan,"-m","mac","--mac-source",t.MAC,"-d",GlobalIPv6,"!","-o",t.Egress,"-j","DROP"}
}
func (t Target) MarkArgs(chain,lan string) []string {
	return []string{"-t","mangle","-A",chain,"-i",lan,"-m","mac","--mac-source",t.MAC,"-d",GlobalIPv6,"-j","MARK","--set-xmark",t.MarkString()}
}
func TargetWGSet(targets []Target) map[string]Target {
	m:=map[string]Target{}
	for _,t:=range targets {m[t.Destination]=t}
	return m
}

func validateTargets(targets []Target) error {
	var hosts []inventory.Host
	wan := ""
	for _, t := range targets {
		hosts = append(hosts, inventory.Host{IPv4:t.IPv4,MAC:t.MAC,Interface:t.Destination})
		if t.Destination=="wan" {
			if wan!="" && wan!=t.Egress { return fmt.Errorf("inconsistent WAN egress") }
			wan=t.Egress
		}
	}
	canonical,err:=BuildEffectiveTargets(hosts,wan)
	if err!=nil { return err }
	byIP:=map[string]Target{}
	for _, t := range canonical { byIP[t.IPv4]=t }
	for _, t := range targets {
		if byIP[t.IPv4]!=t { return fmt.Errorf("noncanonical target for %s",t.IPv4) }
	}
	return nil
}
