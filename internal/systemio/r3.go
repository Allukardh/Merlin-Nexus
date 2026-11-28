package systemio

import (
	"context"
	"os"
	"path/filepath"
	"slices"
)

// R3Runner is passive and restricted to the twelve experimental cells.
// It cannot install rules, execute arbitrary commands or open sockets.
type R3Runner struct{}

func r3Allowed(name string, a []string) bool {
	switch name {
	case "wg":
		return slices.Equal(a, []string{"show", "all", "fwmark"})
	case "ip6tables":
		return slices.Equal(a, []string{"-t", "mangle", "-S"})
	case "ip":
		if slices.Equal(a, []string{"-6", "rule", "show"}) {
			return true
		}
		if len(a) != 6 && len(a) != 8 {
			return false
		}
		if a[0] != "-6" || a[1] != "route" || a[2] != "get" || a[4] != "mark" {
			return false
		}
		if a[3] != "2606:4700:4700::1111" && a[3] != "2001:4860:4860::8888" {
			return false
		}
		if a[5] != "0" && a[5] != "0x40000000" {
			return false
		}
		if len(a) == 6 {
			return true
		}
		return a[6] == "oif" && (a[5] == "0" && a[7] == "ppp0" || a[5] == "0x40000000" && diagnosticWGC(a[7]))
	}
	return false
}

func (R3Runner) Run(ctx context.Context, name string, args ...string) (string, error) {
	if !r3Allowed(name, args) {
		return "", errDiagnosticRefused
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	for _, dir := range []string{"/bin", "/usr/bin", "/sbin", "/usr/sbin"} {
		path := filepath.Join(dir, name)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
			return runDiagnosticCommand(ctx, path, args...)
		}
	}
	return "", errDiagnosticUnavailable
}
