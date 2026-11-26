package iprule

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

type Rule struct {
	Priority int    `json:"priority"`
	From     string `json:"from"`
	Table    string `json:"table"`
	Raw      string `json:"-"`
}

func Parse(r io.Reader) ([]Rule, error) {
	scanner := bufio.NewScanner(r)
	var rules []Rule
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		priorityText := strings.TrimSuffix(fields[0], ":")
		priority, err := strconv.Atoi(priorityText)
		if err != nil {
			return nil, fmt.Errorf("line %d: invalid rule priority %q", lineNo, fields[0])
		}
		rule := Rule{Priority: priority, Raw: line}
		for i := 1; i < len(fields); i++ {
			switch fields[i] {
			case "from":
				if i+1 < len(fields) {
					rule.From = fields[i+1]
				}
			case "lookup", "table":
				if i+1 < len(fields) {
					rule.Table = fields[i+1]
				}
			}
		}
		rules = append(rules, rule)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return rules, nil
}

func TablesForIP(rules []Rule, ip string) []Rule {
	addr, addrErr := netip.ParseAddr(ip)
	var found []Rule
	for _, rule := range rules {
		if rule.From == ip {
			found = append(found, rule)
			continue
		}
		if addrErr != nil || !strings.Contains(rule.From, "/") {
			continue
		}
		prefix, err := netip.ParsePrefix(rule.From)
		if err == nil && prefix.Bits() == addr.BitLen() && prefix.Contains(addr) {
			found = append(found, rule)
		}
	}
	return found
}
