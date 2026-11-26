package vpndirector

import (
	"fmt"
	"net/netip"
	"strings"
)

type Rule struct {
	Enabled   bool   `json:"enabled"`
	Label     string `json:"label"`
	IP        string `json:"ip"`
	Interface string `json:"interface"`
}

func ParseRuleList(raw string) ([]Rule, error) {
	var rules []Rule

	for _, rec := range strings.Split(raw, "<") {
		rec = strings.TrimSpace(strings.ReplaceAll(rec, "\r", ""))
		if rec == "" {
			continue
		}

		p1 := strings.IndexByte(rec, '>')
		if p1 <= 0 {
			continue
		}
		enabledRaw := strings.TrimSpace(rec[:p1])
		rest := rec[p1+1:]

		p2 := strings.IndexByte(rest, '>')
		if p2 <= 0 {
			continue
		}
		label := strings.TrimSpace(rest[:p2])
		rest = rest[p2+1:]

		p3 := strings.Index(rest, ">>")
		if p3 <= 0 {
			continue
		}
		ip := strings.TrimSpace(rest[:p3])
		iface := strings.ToLower(strings.TrimSpace(rest[p3+2:]))

		if enabledRaw != "0" && enabledRaw != "1" {
			continue
		}
		addr, err := netip.ParseAddr(ip)
		if err != nil || !addr.Is4() {
			continue
		}
		if label == "" {
			label = ip
		}
		if iface == "" {
			iface = "wan"
		}

		rules = append(rules, Rule{
			Enabled:   enabledRaw == "1",
			Label:     label,
			IP:        ip,
			Interface: iface,
		})
	}

	if len(rules) == 0 {
		return nil, fmt.Errorf("VPN Director rule list contained no valid records")
	}
	return rules, nil
}

func ManagedRules(rules []Rule) []Rule {
	managed := make([]Rule, 0, len(rules))
	for _, rule := range rules {
		if rule.Enabled && strings.HasPrefix(rule.Interface, "wgc") {
			managed = append(managed, rule)
		}
	}
	return managed
}
