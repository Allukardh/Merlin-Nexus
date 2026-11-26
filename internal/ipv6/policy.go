package ipv6

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/Allukardh/Merlin-Nexus/internal/inventory"
)

const (
	MarkMask      = 0xf0000
	FirstPriority = 12101
	LastPriority  = 12105
	GlobalIPv6    = "2000::/3"
)

type Target struct {
	IPv4      string
	MAC       string
	WireGuard string
	Priority  int
	Mark      int
}

func BuildTargets(hosts []inventory.Host) ([]Target, error) {
	targets := make([]Target, 0, len(hosts))
	used := map[string]bool{}
	for _, h := range hosts {
		if used[h.MAC] {
			return nil, fmt.Errorf("MAC %s appears twice in policy", h.MAC)
		}
		used[h.MAC] = true
		if len(h.Interface) != 4 || !strings.HasPrefix(h.Interface, "wgc") {
			return nil, fmt.Errorf("unsupported WireGuard target %q", h.Interface)
		}
		n, err := strconv.Atoi(strings.TrimPrefix(h.Interface, "wgc"))
		if err != nil || n < 1 || n > 5 {
			return nil, fmt.Errorf("invalid WireGuard instance %q", h.Interface)
		}
		targets = append(targets, Target{IPv4: h.IPv4, MAC: h.MAC, WireGuard: h.Interface, Priority: 12100 + n, Mark: n * 0x10000})
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].IPv4 < targets[j].IPv4 })
	return targets, nil
}
func (t Target) MarkString() string { return fmt.Sprintf("0x%x/0x%x", t.Mark, MarkMask) }
func (t Target) PolicyArgs() []string {
	return []string{"-6", "rule", "add", "pref", strconv.Itoa(t.Priority), "fwmark", t.MarkString(), "lookup", t.WireGuard}
}
func (t Target) GuardArgs(chain, lan string) []string {
	return []string{"-t", "filter", "-A", chain, "-i", lan, "-m", "mac", "--mac-source", t.MAC, "-d", GlobalIPv6, "!", "-o", t.WireGuard, "-j", "DROP"}
}
func (t Target) MarkArgs(chain, lan string) []string {
	return []string{"-t", "mangle", "-A", chain, "-i", lan, "-m", "mac", "--mac-source", t.MAC, "-d", GlobalIPv6, "-j", "MARK", "--set-xmark", t.MarkString()}
}
func TargetWGSet(targets []Target) map[string]Target {
	m := map[string]Target{}
	for _, t := range targets {
		m[t.WireGuard] = t
	}
	return m
}
