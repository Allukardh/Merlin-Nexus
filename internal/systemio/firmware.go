package systemio

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// FirmwareRunner uses explicit native paths, never a shell or Entware.
// The preview allowlist contains only discovery/probe commands; command
// argument ownership still belongs to the calling read-only adapter.
type FirmwareRunner struct{}

func (FirmwareRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	switch name {
	case "ip", "wg", "nvram", "ping", "ping6":
	case "iptables", "ip6tables":
		if len(args)!=3 || args[0]!="-t" || (args[1]!="filter" && args[1]!="mangle") || args[2]!="-S" { return "",fmt.Errorf("preview firewall runner permits only table inspection") }
	case "cru":
		if len(args)!=1 || args[0]!="l" { return "",fmt.Errorf("preview cron runner permits only listing") }
	default:
		return "", fmt.Errorf("firmware command not allowed: %q", name)
	}
	for _, dir := range []string{"/bin", "/usr/bin", "/sbin", "/usr/sbin"} {
		path := filepath.Join(dir, name)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
			out, err := exec.CommandContext(ctx, path, args...).CombinedOutput()
			return string(out), err
		}
	}
	return "", fmt.Errorf("native firmware command unavailable: %s", name)
}
