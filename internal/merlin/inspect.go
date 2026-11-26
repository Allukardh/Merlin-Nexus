package merlin

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Allukardh/Merlin-Nexus/internal/iprule"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
	"github.com/Allukardh/Merlin-Nexus/internal/vpndirector"
)

const (
	VPNDirectorPrimary  = "/jffs/openvpn/vpndirector_rulelist"
	VPNDirectorFallback = "/jffs/nvram/vpndirector_rulelist"
)

var wgcRE = regexp.MustCompile(`^wgc([0-9]+)$`)

type Firmware struct {
	ProductID string `json:"product_id,omitempty"`
	Firmver   string `json:"firmver,omitempty"`
	BuildNo   string `json:"build_no,omitempty"`
	ExtendNo  string `json:"extend_no,omitempty"`
}

type WireGuard struct {
	Name                string `json:"name"`
	LatestHandshakeUnix int64  `json:"latest_handshake_unix,omitempty"`
	RouteTablePresent   bool   `json:"route_table_present"`
}

type Device struct {
	Label         string        `json:"label"`
	IP            string        `json:"ip"`
	BaseInterface string        `json:"base_interface"`
	MatchingRules []iprule.Rule `json:"matching_rules,omitempty"`
}

type Snapshot struct {
	Firmware        Firmware           `json:"firmware"`
	VPNDirectorPath string             `json:"vpn_director_path,omitempty"`
	VPNDirector     []vpndirector.Rule `json:"vpn_director,omitempty"`
	ManagedDevices  []Device           `json:"managed_devices,omitempty"`
	IPRules         []iprule.Rule      `json:"ip_rules,omitempty"`
	WireGuard       []WireGuard        `json:"wireguard,omitempty"`
	WANInterface    string             `json:"wan_interface,omitempty"`
	Warnings        []string           `json:"warnings,omitempty"`
}

func Inspect(ctx context.Context, runner systemio.Runner, files systemio.FileReader) Snapshot {
	var snap Snapshot
	snap.Firmware = Firmware{
		ProductID: nvram(ctx, runner, "productid"),
		Firmver:   nvram(ctx, runner, "firmver"),
		BuildNo:   nvram(ctx, runner, "buildno"),
		ExtendNo:  nvram(ctx, runner, "extendno"),
	}

	rawDirector, path, err := readFirst(files, VPNDirectorPrimary, VPNDirectorFallback)
	if err != nil {
		snap.Warnings = append(snap.Warnings, "vpn_director_unreadable: "+err.Error())
	} else {
		snap.VPNDirectorPath = path
		rules, parseErr := vpndirector.ParseRuleList(string(rawDirector))
		if parseErr != nil {
			snap.Warnings = append(snap.Warnings, "vpn_director_invalid: "+parseErr.Error())
		} else {
			snap.VPNDirector = rules
		}
	}

	if out, runErr := runner.Run(ctx, "ip", "-4", "rule", "show"); runErr != nil {
		snap.Warnings = append(snap.Warnings, "ip_rule_unavailable: "+runErr.Error())
	} else if rules, parseErr := iprule.Parse(strings.NewReader(out)); parseErr != nil {
		snap.Warnings = append(snap.Warnings, "ip_rule_invalid: "+parseErr.Error())
	} else {
		snap.IPRules = rules
	}

	snap.WireGuard = discoverWireGuard(ctx, runner, &snap.Warnings)
	snap.WANInterface = detectWAN(ctx, runner)
	if snap.WANInterface == "" {
		snap.Warnings = append(snap.Warnings, "wan_interface_unknown")
	}

	for _, rule := range vpndirector.ManagedRules(snap.VPNDirector) {
		snap.ManagedDevices = append(snap.ManagedDevices, Device{
			Label:         rule.Label,
			IP:            rule.IP,
			BaseInterface: rule.Interface,
			MatchingRules: iprule.TablesForIP(snap.IPRules, rule.IP),
		})
	}
	return snap
}

func discoverWireGuard(ctx context.Context, runner systemio.Runner, warnings *[]string) []WireGuard {
	out, err := runner.Run(ctx, "wg", "show", "interfaces")
	if err != nil {
		*warnings = append(*warnings, "wg_interfaces_unavailable: "+err.Error())
		return nil
	}
	var names []string
	for _, name := range strings.Fields(out) {
		name = strings.TrimSpace(name)
		if wgcRE.MatchString(name) {
			names = append(names, name)
		}
	}
	sort.Slice(names, func(i, j int) bool { return wgcNumber(names[i]) < wgcNumber(names[j]) })

	result := make([]WireGuard, 0, len(names))
	for _, name := range names {
		hsOut, _ := runner.Run(ctx, "wg", "show", name, "latest-handshakes")
		routeOut, routeErr := runner.Run(ctx, "ip", "-4", "route", "show", "table", name)
		result = append(result, WireGuard{
			Name:                name,
			LatestHandshakeUnix: latestHandshake(hsOut),
			RouteTablePresent:   routeErr == nil && strings.TrimSpace(routeOut) != "",
		})
	}
	return result
}

func latestHandshake(raw string) int64 {
	var latest int64
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		epoch, err := strconv.ParseInt(fields[len(fields)-1], 10, 64)
		if err == nil && epoch > latest {
			latest = epoch
		}
	}
	return latest
}

func detectWAN(ctx context.Context, runner systemio.Runner) string {
	if _, err := runner.Run(ctx, "ip", "link", "show", "ppp0"); err == nil {
		return "ppp0"
	}
	if wan := nvram(ctx, runner, "wan0_ifname"); wan != "" {
		if _, err := runner.Run(ctx, "ip", "link", "show", wan); err == nil {
			return wan
		}
	}
	out, err := runner.Run(ctx, "ip", "-4", "route", "show", "default")
	if err != nil {
		return ""
	}
	fields := strings.Fields(out)
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == "dev" {
			return fields[i+1]
		}
	}
	return ""
}

func nvram(ctx context.Context, runner systemio.Runner, key string) string {
	out, err := runner.Run(ctx, "nvram", "get", key)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

func readFirst(files systemio.FileReader, paths ...string) ([]byte, string, error) {
	var last error
	for _, path := range paths {
		b, err := files.ReadFile(path)
		if err == nil {
			return b, path, nil
		}
		last = err
	}
	return nil, "", fmt.Errorf("no VPN Director rule list found: %w", last)
}

func wgcNumber(name string) int {
	m := wgcRE.FindStringSubmatch(name)
	if len(m) != 2 {
		return 1 << 30
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return 1 << 30
	}
	return n
}
