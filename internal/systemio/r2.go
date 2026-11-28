package systemio

import (
    "context"
    "os"
    "path/filepath"
    "slices"
)

// R2Runner is deliberately separate from the general diagnostic runner.
// Only the exact passive reads needed by the one-shot R2 experiment are allowed.
type R2Runner struct{}

func r2Allowed(name string, a []string) bool {
    switch name {
    case "ip":
        for _, allowed := range [][]string{
            {"-6", "rule", "show"},
            {"-6", "route", "get", "2606:4700:4700::1111", "mark", "0"},
            {"-6", "route", "get", "2606:4700:4700::1111", "mark", "0x40000000"},
            {"-6", "route", "get", "2606:4700:4700::1111", "mark", "0x40000000", "oif", "wgc1"},
        } {
            if slices.Equal(a, allowed) { return true }
        }
    case "ip6tables":
        return slices.Equal(a, []string{"-t", "mangle", "-S"})
    case "wg":
        return slices.Equal(a, []string{"show", "all", "fwmark"})
    }
    return false
}

func (R2Runner) Run(ctx context.Context, name string, args ...string) (string, error) {
    if !r2Allowed(name, args) { return "", errDiagnosticRefused }
    if err := ctx.Err(); err != nil { return "", err }
    for _, dir := range []string{"/bin", "/usr/bin", "/sbin", "/usr/sbin"} {
        path := filepath.Join(dir, name)
        if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
            return runDiagnosticCommand(ctx, path, args...)
        }
    }
    return "", errDiagnosticUnavailable
}
