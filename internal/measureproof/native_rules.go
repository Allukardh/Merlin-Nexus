package measureproof

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// Private closed-cell native port. No generic mutation runner is exported.
type nativeRulePort struct{}

func (nativeRulePort) Run(ctx context.Context, name string, args ...string) (string, error) {
	if name == "ip" && len(args) >= 2 && args[1] == "route" && len(args) >= 3 && args[2] == "get" {
		return (systemio.R3Runner{}).Run(ctx, name, args...)
	}
	return (systemio.R4Runner{}).Run(ctx, name, args...)
}
func nativeRuleArgs(c cycleCell, op ruleOperation) ([]string, bool) {
	if !validSocketCell(c) || c.mark != 0x40000000 {
		return nil, false
	}
	verb, pref := "add", "10001"
	switch op {
	case addGuard:
	case addLookup:
		pref = "10000"
	case deleteLookup:
		verb, pref = "del", "10000"
	case deleteGuard:
		verb = "del"
	default:
		return nil, false
	}
	args := []string{"-6", "rule", verb, "pref", pref, "iif", "lo", "to", c.target.Addr().String() + "/128", "fwmark", "0x40000000/0xffffffff"}
	if pref == "10001" {
		args = append(args, "prohibit")
	} else {
		args = append(args, "lookup", c.iface)
	}
	return args, true
}

// This exact native error and exit code were observed in R3. No generic
// nonzero exit, substring match, timeout or local exec failure is accepted.
func nativeProhibit(code int, raw string) bool {
	return code == 2 && strings.TrimSpace(raw) == "RTNETLINK answers: Permission denied"
}

type nativeRuleOutput struct {
	b        bytes.Buffer
	cancel   context.CancelFunc
	overflow bool
}

func (w *nativeRuleOutput) Write(p []byte) (int, error) {
	if w.overflow || len(p) > 8192-w.b.Len() {
		w.overflow = true
		w.cancel()
		return len(p), nil
	}
	return w.b.Write(p)
}

// Only callers with prevalidated fixed arguments use this private function.
func nativeIP(ctx context.Context, args []string) (string, int, error) {
	if ctx.Err() != nil {
		return "", -1, ctx.Err()
	}
	path := ""
	for _, dir := range []string{"/bin", "/usr/bin", "/sbin", "/usr/sbin"} {
		p := filepath.Join(dir, "ip")
		if i, e := os.Stat(p); e == nil && i.Mode().IsRegular() && i.Mode().Perm()&0111 != 0 {
			path = p
			break
		}
	}
	if path == "" {
		return "", -1, errRuleOwnership
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	w := &nativeRuleOutput{cancel: cancel}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/bin:/usr/bin:/sbin:/usr/sbin"}
	cmd.Stdout = w
	cmd.Stderr = w
	cmd.WaitDelay = time.Second
	e := cmd.Run()
	if w.overflow || ctx.Err() != nil {
		return "", -1, errRuleOwnership
	}
	if e == nil {
		return w.b.String(), 0, nil
	}
	var exit *exec.ExitError
	if errors.As(e, &exit) && exit.ExitCode() > 0 {
		return w.b.String(), exit.ExitCode(), nil
	}
	return "", -1, errRuleOwnership
}
func (nativeRulePort) change(ctx context.Context, c cycleCell, op ruleOperation) error {
	args, ok := nativeRuleArgs(c, op)
	if !ok {
		return errRuleOwnership
	}
	raw, code, e := nativeIP(ctx, args)
	if e != nil || code != 0 || strings.TrimSpace(raw) != "" {
		return errRuleOwnership
	}
	return nil
}
func (p nativeRulePort) proveBlocked(ctx context.Context, c cycleCell) error {
	if !validSocketCell(c) || c.mark != 0x40000000 {
		return errRuleOwnership
	}
	target := c.target.Addr().String()
	raw, code, e := nativeIP(ctx, []string{"-6", "route", "get", target, "mark", "0x40000000"})
	if e != nil || !nativeProhibit(code, raw) {
		return errRuleOwnership
	}
	raw, e = p.Run(ctx, "ip", "-6", "route", "get", target, "mark", "0")
	if e != nil {
		return errRuleOwnership
	}
	if _, ok := cycleRouteSource(raw, c.target.Addr(), "ppp0", 0); !ok {
		return errRuleOwnership
	}
	return nil
}
