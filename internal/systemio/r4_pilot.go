package systemio

import (
	"context"
	"os"
	"path/filepath"
	"slices"
)

// R4PilotRunner observes only the closed WGC1/Cloudflare pilot. The optional
// security table may not be loaded; that is not proof of an empty table. This runner has no mutation or socket capability.
type R4PilotRunner struct{}

func r4PilotAllowed(name string, a []string) bool {
	if name == "cat" && (slices.Equal(a, []string{"/proc/net/ip6_tables_names"}) || slices.Equal(a, []string{"/proc/net/ip_tables_names"})) {
		return true
	}
	if name == "ip" {
		if slices.Equal(a, []string{"-6", "route", "get", "2606:4700:4700::1111", "mark", "0", "oif", "wgc1"}) {
			return true
		}
		if slices.Equal(a, []string{"-6", "route", "show", "table", "local"}) {
			return true
		}
		if len(a) == 6 && slices.Equal(a[:5], []string{"-6", "route", "get", "2606:4700:4700::1111", "mark"}) {
			return a[5] == "0" || a[5] == "0x40000000" || a[5] == "0x40000001"
		}
		if len(a) == 5 && (a[3] == "dev" || a[3] == "table") && diagnosticWGC(a[4]) && a[4] != "wgc1" {
			return false
		}
	}
	if name == "ip6tables" && len(a) == 3 && a[0] == "-t" && a[2] == "-S" && (a[1] == "nat" || a[1] == "security") {
		return true
	}
	if name == "wg" && len(a) == 3 && diagnosticWGC(a[1]) && a[1] != "wgc1" {
		return false
	}
	return r4Allowed(name, a)
}

func (R4PilotRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	if !r4PilotAllowed(name, args) {
		return "", errDiagnosticRefused
	}
	if e := ctx.Err(); e != nil {
		return "", e
	}
	for _, dir := range []string{"/bin", "/usr/bin", "/sbin", "/usr/sbin"} {
		path := filepath.Join(dir, name)
		if info, e := os.Stat(path); e == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
			return runDiagnosticCommand(ctx, path, args...)
		}
	}
	return "", errDiagnosticUnavailable
}
