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
	case "ip":
		if !readOnlyIP(args){return "",fmt.Errorf("preview ip runner permits only inspection")}
	case "wg":
		if len(args)<2 || args[0]!="show" || (args[1]!="interfaces" && (len(args)!=3 || args[2]!="latest-handshakes")){return "",fmt.Errorf("preview wg runner permits only interface/handshake inspection")}
	case "nvram":
		if len(args)!=2 || args[0]!="get"{return "",fmt.Errorf("preview nvram runner permits only get")}
	case "ping", "ping6":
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

func readOnlyIP(args []string)bool{
 if len(args)==0{return false}
 if args[0]=="-4"||args[0]=="-6"{args=args[1:]}
 if len(args)<2{return false}
 switch args[0]{
 case "rule","neigh","link","addr":return args[1]=="show"||args[1]=="list"
 case "route":return args[1]=="show"||args[1]=="get"||args[1]=="list"
 default:return false
 }
}
