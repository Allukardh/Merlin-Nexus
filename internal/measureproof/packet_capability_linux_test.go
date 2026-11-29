//go:build linux && (amd64 || arm64)

package measureproof

import (
	"context"
	"errors"
	"os"
	"syscall"
	"testing"
)

func TestDormantPacketSocketRejectsWrongDomain(t *testing.T) {
	if dormantPacketSocket(-1) {
		t.Fatal("invalid fd accepted")
	}
	fd, e := syscall.Socket(syscall.AF_INET6, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer syscall.Close(fd)
	if dormantPacketSocket(fd) {
		t.Fatal("ordinary UDP socket accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e = probeNativePacketCapability(ctx); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
}
func TestDormantPacketCapabilityLocal(t *testing.T) {
	if _, e := os.Stat("/proc/net/packet"); errors.Is(e, os.ErrNotExist) {
		t.Skip("packet subsystem not present")
	}
	e := probeNativePacketCapability(context.Background())
	if errors.Is(e, syscall.EPERM) || errors.Is(e, syscall.EACCES) || errors.Is(e, syscall.EAFNOSUPPORT) || errors.Is(e, syscall.EPROTONOSUPPORT) {
		t.Skip("packet socket capability unavailable")
	}
	if e != nil {
		t.Fatal(e)
	}
}
