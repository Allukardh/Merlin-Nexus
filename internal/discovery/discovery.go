package discovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Allukardh/Merlin-Nexus/internal/inventory"
	"github.com/Allukardh/Merlin-Nexus/internal/routeverify"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

type Routes struct {
	Interface string `json:"interface,omitempty"`
	ReadOK    bool   `json:"read_ok"`
	// Coverage retains full default/split-default semantics.
	Coverage  bool   `json:"default_coverage"`
	// PublicIPv6Coverage is separate: the selected WGC covers the global
	// unicast policy space, not necessarily the full IPv6 address space.
	PublicIPv6Coverage bool `json:"public_ipv6_coverage,omitempty"`
	Raw       string `json:"raw,omitempty"`
}

type Tunnel struct {
	Name          string `json:"name"`
	HandshakeUnix int64  `json:"handshake_unix,omitempty"`
	HandshakeRead bool   `json:"handshake_read"`
	IPv4          Routes `json:"ipv4"`
	IPv6          Routes `json:"ipv6"`
}

type Snapshot struct {
	ObservedAt          int64             `json:"observed_at"`
	Inventory           inventory.Sources `json:"inventory"`
	IntentFingerprint   string            `json:"intent_fingerprint,omitempty"`
	WAN4                Routes            `json:"wan4"`
	WAN6                Routes            `json:"wan6"`
	LinkInventoryRead bool `json:"link_inventory_read"`
	Links []string `json:"links,omitempty"`
	LinkIssue string `json:"link_issue,omitempty"`
	WireGuardInventoryRead bool `json:"wireguard_inventory_read"`
	NeighborsRead bool `json:"neighbors_read"`
	Neighbors []routeverify.Neighbor `json:"neighbors,omitempty"`
	NeighborIssue string `json:"neighbor_issue,omitempty"`
	Tunnels             []Tunnel          `json:"tunnels"`
	Rules4              string            `json:"rules4,omitempty"`
	Rules6              string            `json:"rules6,omitempty"`
	Issues              []string          `json:"issues,omitempty"`
	ObservationComplete bool              `json:"observation_complete"`
	ApplyEnabled        bool              `json:"apply_enabled"`
}

// readInventory reads a single strict VPN Director snapshot. Hash the exact
// source bytes and DHCP reservations for future before-commit validation.
func readInventory(ctx context.Context, runner systemio.Runner, files systemio.FileReader) (inventory.Sources, string, error) {
 s,raw,err:=inventory.ReadDirector(files.ReadFile)
 if err!=nil{return s,"",err}
 res,err:=runner.Run(ctx,"nvram","get","dhcp_staticlist")
 if err!=nil{return s,"",fmt.Errorf("DHCP reservation read failed: %w",err)}
 if err=s.Resolve(res);err!=nil{return s,"",err}

	h := sha256.New()
	fmt.Fprintf(h, "%d:", len(s.VPNDirectorPath))
	h.Write([]byte(s.VPNDirectorPath))
	fmt.Fprintf(h, "%d:", len(raw))
	h.Write(raw)
	fmt.Fprintf(h, "%d:", len(res))
	h.Write([]byte(res))
	return s, hex.EncodeToString(h.Sum(nil)), nil
}

func devOf(fields []string) string {
	// Multipath is outside the first single-WAN / single-WGC scope.
	for _, field := range fields {
		if field == "nexthop" {
			return ""
		}
	}
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == "dev" {
			return fields[i+1]
		}
	}
	return ""
}

func coverage(raw, iface, family string) bool {
	if iface == "" {
		return false
	}
	left, right := false, false
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || devOf(f) != iface {
			continue
		}
		switch f[0] {
		case "default":
			return true
		case "0.0.0.0/0":
			if family == "-4" { return true }
		case "::/0":
			if family == "-6" { return true }
		case "0.0.0.0/1":
			if family == "-4" { left = true }
		case "128.0.0.0/1":
			if family == "-4" { right = true }
		case "::/1":
			if family == "-6" { left = true }
		case "8000::/1":
			if family == "-6" { right = true }
		}
	}
	return left && right
}

func wanInterface(raw string) string {
	devices := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || (f[0] != "default" && f[0] != "0.0.0.0/0" && f[0] != "::/0") {
			continue
		}
		dev := devOf(f)
		if dev == "" || strings.HasPrefix(dev, "wgc") || strings.HasPrefix(dev, "tun") {
			return ""
		}
		devices[dev] = true
	}
	if len(devices) != 1 {
		return ""
	}
	for dev := range devices {
		return dev
	}
	return ""
}

func latestHandshake(raw string) (int64, bool) {
	var latest int64
	rows := 0
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 { continue }
		if len(f) != 2 { return 0, false }
		epoch, err := strconv.ParseInt(f[1], 10, 64)
		if err != nil || epoch < 0 { return 0, false }
		if epoch > latest { latest = epoch }
		rows++
	}
	return latest, rows > 0
}

// Read is inspection only. Successful table discovery is not proof of
// end-to-end connectivity; a missing/ambiguous observation is not an outage.
func Read(ctx context.Context, runner systemio.Runner, files systemio.FileReader, now int64) Snapshot {
	return read(ctx,runner,files,now,false)
}

// ReadWithoutRequiredWAN6 is for diagnostic observation or an independently
// selected policy with no forwarded WAN IPv6. It still reads the actual
// IPv6 main table and reports its coverage honestly. A successful read
// with no default or split-default row is distinct from failed or
// ambiguous discovery. This is structural discovery, never containment
// proof or automatic permission to choose a degraded policy.
func ReadWithoutRequiredWAN6(ctx context.Context,runner systemio.Runner,files systemio.FileReader,now int64) Snapshot {
	return read(ctx,runner,files,now,true)
}

func noIPv6DefaultRows(raw string)bool{
	for _,line:=range strings.Split(raw,"\n"){
		fields:=strings.Fields(line)
		if len(fields)==0{continue}
		// Reject explicit default/split-default tokens even on unusual
		// route rows (e.g. unreachable/blackhole or multipath).
		for _,v:=range fields{
			switch v{case "default","::/0","::/1","8000::/1":return false}
		}
	}
	return true
}

func read(ctx context.Context,runner systemio.Runner,files systemio.FileReader,now int64,optionalWAN6 bool) Snapshot {
	s := Snapshot{ObservedAt: now}
	var err error
	s.Inventory, s.IntentFingerprint, err = readInventory(ctx, runner, files)
	if err != nil { s.Issues = append(s.Issues, err.Error()) }
	read := func(label, name string, args ...string) (string, bool) {
		out, err := runner.Run(ctx, name, args...)
		if err != nil {
			s.Issues = append(s.Issues, fmt.Sprintf("%s unavailable: %v", label, err))
			return "", false
		}
		return out, true
	}
	var ok4, ok6 bool
	s.Rules4, ok4 = read("IPv4 rules", "ip", "-4", "rule", "show")
	s.Rules6, ok6 = read("IPv6 rules", "ip", "-6", "rule", "show")
	if ok4 && strings.TrimSpace(s.Rules4) == "" { s.Issues = append(s.Issues, "empty IPv4 rules") }
	if ok6 && strings.TrimSpace(s.Rules6) == "" { s.Issues = append(s.Issues, "empty IPv6 rules") }
	for _, family := range []string{"-4", "-6"} {
		raw, ok := read(family+" main routes", "ip", family, "route", "show", "table", "main")
		r := Routes{ReadOK: ok, Raw: raw, Interface: wanInterface(raw)}
		r.Coverage = ok && coverage(raw, r.Interface, family)
		if !r.Coverage && !(optionalWAN6 && family=="-6" && ok && noIPv6DefaultRows(raw)) { s.Issues = append(s.Issues, family+" WAN default missing or ambiguous") }
		if family == "-4" { s.WAN4 = r } else { s.WAN6 = r }
	}
	ifaces, ok := read("WireGuard interfaces", "wg", "show", "interfaces")
	if ok {
		s.WireGuardInventoryRead = true
		seen := map[string]bool{}
		for _, name := range strings.Fields(ifaces) {
			if len(name) != 4 || !strings.HasPrefix(name, "wgc") || name[3] < '1' || name[3] > '5' {
				continue
			}
			if seen[name] { s.WireGuardInventoryRead = false; s.Issues = append(s.Issues, "duplicate WireGuard interface "+name); continue }
			seen[name] = true
			t := Tunnel{Name: name}
			hs, good := read(name+" handshake", "wg", "show", name, "latest-handshakes")
			if good {
				t.HandshakeUnix, t.HandshakeRead = latestHandshake(hs)
				if !t.HandshakeRead { s.Issues = append(s.Issues, name+" handshake malformed/empty") }
			}
			for _, family := range []string{"-4", "-6"} {
				raw, good := read(name+" "+family+" routes", "ip", family, "route", "show", "table", name)
				r := Routes{Interface: name, ReadOK: good, Raw: raw, Coverage: good && coverage(raw, name, family)}
				if family == "-4" { t.IPv4 = r } else {
					r.PublicIPv6Coverage = good && !r.Coverage && publicIPv6TunnelCoverage(raw,name)
					t.IPv6 = r
				}
			}
			s.Tunnels = append(s.Tunnels, t)
		}
	}
	sort.Slice(s.Tunnels, func(i, j int) bool { return s.Tunnels[i].Name < s.Tunnels[j].Name })
	linkRaw, linkErr := runner.Run(ctx,"ip","link","show")
	if linkErr==nil {s.Links,linkErr=parseLinks(linkRaw)}
	if linkErr!=nil{s.LinkIssue=linkErr.Error()}else{s.LinkInventoryRead=true}
	raw, neighErr := runner.Run(ctx, "ip", "-6", "neigh", "show", "dev", "br0")
	if neighErr == nil { s.Neighbors, neighErr = routeverify.Neighbors(raw,"br0") }
	if neighErr != nil { s.NeighborIssue = neighErr.Error() } else { s.NeighborsRead = true }
	s.ObservationComplete = len(s.Issues) == 0 && ctx.Err()==nil
	return s
}

var linkHeader=regexp.MustCompile(`^[0-9]+: ([^ ]+):[[:space:]]`)
var linkName=regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)
func parseLinks(raw string)([]string,error){
 seen:=map[string]bool{}
 var out []string
 for _,line:=range strings.Split(raw,"\n"){
  if strings.TrimSpace(line)==""{continue}
  if line[0]==' '||line[0]=='\t'{continue}
  m:=linkHeader.FindStringSubmatch(line)
  if len(m)!=2{return nil,fmt.Errorf("unrecognized link inventory row")}
  name:=strings.SplitN(m[1],"@",2)[0]
  if !linkName.MatchString(name)||seen[name]{return nil,fmt.Errorf("invalid or duplicate link name")}
  seen[name]=true;out=append(out,name)
 }
 if !seen["lo"]||!seen["br0"]{return nil,fmt.Errorf("link inventory lacks expected native interfaces")}
 sort.Strings(out);return out,nil
}
