package inventory

import (
	"context"
 "errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strings"
)

const (
	VPNDirectorPrimary  = "/jffs/openvpn/vpndirector_rulelist"
	VPNDirectorFallback = "/jffs/nvram/vpndirector_rulelist"
)

type VPNRule struct {
	Enabled     bool
	Description string
	LocalIPv4   string
	RemoteIP    string
	Interface   string
}
type Reservation struct {
	IPv4 string
	MAC  string
}
type Host struct {
	IPv4      string
	MAC       string
	Interface string
}
type Sources struct {
 IntentStatus string `json:"intent_status"`
	VPNDirectorPath string
	VPNRules        []VPNRule
	Reservations    []Reservation
	Hosts           []Host
}

func validIPv4(ip string) bool {
	v, err := netip.ParseAddr(ip)
	return err == nil && v.Is4() && v.String() == ip
}
func validMAC(mac string) (string, bool) {
	parsed, err := net.ParseMAC(mac)
	if err != nil || len(parsed) != 6 {
		return "", false
	}
	return strings.ToUpper(parsed.String()), true
}
func normalizeInterface(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func ParseVPNDirector(raw string) ([]VPNRule, error) {
	var rules []VPNRule
	for _, record := range strings.Split(raw, "<") {
		record = strings.TrimSpace(strings.TrimSuffix(record, "\r"))
		if record == "" {
			continue
		}
		columns := strings.Split(record, ">")
		if len(columns) != 5 {
			return nil, fmt.Errorf("VPN Director malformed record (%d columns)", len(columns))
		}
		for i := range columns {
			columns[i] = strings.TrimSpace(columns[i])
		}
		if columns[0] != "0" && columns[0] != "1" {
			return nil, fmt.Errorf("VPN Director invalid enabled state")
		}
		r := VPNRule{Enabled: columns[0] == "1", Description: columns[1], LocalIPv4: columns[2], RemoteIP: columns[3], Interface: normalizeInterface(columns[4])}
		if r.Enabled {
			if !validIPv4(r.LocalIPv4) {
				return nil, fmt.Errorf("enabled VPN Director rule %q needs an exact IPv4 host", r.Description)
			}
			if r.RemoteIP != "" {
				return nil, fmt.Errorf("remote-IP exception unsupported for %q", r.Description)
			}
			switch r.Interface {
			case "wan", "wgc1", "wgc2", "wgc3", "wgc4", "wgc5", "ovpnc1", "ovpnc2", "ovpnc3", "ovpnc4", "ovpnc5":
			default:
				return nil, fmt.Errorf("unsupported VPN Director target %q", r.Interface)
			}
		}
		rules = append(rules, r)
	}
	if len(rules) == 0 {
		return nil, fmt.Errorf("empty VPN Director rulelist; refuse to infer policy")
	}
	return rules, nil
}

func ParseDHCPReservations(raw string) ([]Reservation, error) {
	var list []Reservation
	byIP := map[string]string{}
	byMAC := map[string]string{}
	for _, record := range strings.Split(raw, "<") {
		record = strings.TrimSpace(strings.TrimSuffix(record, "\r"))
		if record == "" {
			continue
		}
		columns := strings.Split(record, ">")
		if len(columns) < 2 {
			return nil, fmt.Errorf("invalid DHCP reservation record")
		}
		mac, ok := validMAC(strings.TrimSpace(columns[0]))
		ip := strings.TrimSpace(columns[1])
		if !ok || !validIPv4(ip) {
			return nil, fmt.Errorf("invalid DHCP reservation MAC or IPv4")
		}
		if old, exists := byIP[ip]; exists && old != mac {
			return nil, fmt.Errorf("multiple MACs assigned to reserved IP %s", ip)
		}
		if old, exists := byMAC[mac]; exists && old != ip {
			return nil, fmt.Errorf("MAC %s reserved for multiple IPv4 addresses", mac)
		}
		byIP[ip] = mac
		byMAC[mac] = ip
	}
	for ip, mac := range byIP {
		list = append(list, Reservation{IPv4: ip, MAC: mac})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].IPv4 < list[j].IPv4 })
	return list, nil
}

func BuildHosts(rules []VPNRule, reservations []Reservation) ([]Host, error) {
	index := map[string]string{}
	for _, r := range reservations {
		index[r.IPv4] = r.MAC
	}
	active := map[string]bool{}
	var hosts []Host
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if active[r.LocalIPv4] {
			return nil, fmt.Errorf("multiple enabled VPN Director rules for %s", r.LocalIPv4)
		}
		active[r.LocalIPv4] = true
		if !strings.HasPrefix(r.Interface, "wgc") {
			continue
		}
		mac, ok := index[r.LocalIPv4]
		if !ok {
			return nil, fmt.Errorf("missing DHCP reservation for VPN Director device %s", r.LocalIPv4)
		}
		hosts = append(hosts, Host{IPv4: r.LocalIPv4, MAC: mac, Interface: r.Interface})
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].IPv4 < hosts[j].IPv4 })
	return hosts, nil
}

const (
 IntentSelected="selected"
 IntentZero="zero_selection"
 IntentEmptyUnconfirmed="empty_unconfirmed"
 IntentUnavailable="unavailable"
 IntentInvalid="invalid"
)
// ReadDirector never falls back from a readable but invalid primary, or
// from a primary read error other than explicit not-exist.
func ReadDirector(read func(string)([]byte,error))(s Sources,raw []byte,err error){
 s.IntentStatus=IntentUnavailable
 for _,p:=range []string{VPNDirectorPrimary,VPNDirectorFallback}{
  b,e:=read(p)
  if errors.Is(e,os.ErrNotExist){continue}
  if e!=nil{return s,nil,fmt.Errorf("VPN Director source read failed: %w",e)}
  s.VPNDirectorPath=p
  if strings.TrimSpace(string(b))==""{s.IntentStatus=IntentEmptyUnconfirmed;return s,nil,fmt.Errorf("empty VPN Director source lacks explicit zero-selection evidence")}
  s.VPNRules,e=ParseVPNDirector(string(b))
  if e!=nil{s.IntentStatus=IntentInvalid;return s,nil,e}
  return s,b,nil
 }
 return s,nil,fmt.Errorf("VPN Director source unavailable")
}
// Resolve completes the inventory only after DHCP was successfully read.
// A parsed, nonempty list with no managed hosts is explicit zero intent.
func(s *Sources)Resolve(raw string)error{
 s.IntentStatus=IntentInvalid
 var e error
 s.Reservations,e=ParseDHCPReservations(raw);if e!=nil{return e}
 s.Hosts,e=BuildHosts(s.VPNRules,s.Reservations);if e!=nil{return e}
 if len(s.VPNRules)==0{return fmt.Errorf("no parsed Director records")}
 s.IntentStatus=IntentSelected;if len(s.Hosts)==0{s.IntentStatus=IntentZero}
 return nil
}
func ReadSources(ctx context.Context) (Sources, error) {
 out,_,err:=ReadDirector(os.ReadFile)
 if err!=nil{return out,err}
 raw,err:=exec.CommandContext(ctx,"nvram","get","dhcp_staticlist").CombinedOutput()
 if err!=nil{return out,fmt.Errorf("nvram get dhcp_staticlist: %w",err)}
 err=out.Resolve(string(raw))
 return out,err
}
