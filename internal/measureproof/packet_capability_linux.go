//go:build linux && (amd64 || arm64)

package measureproof

import (
	"context"
	"errors"
	"os"
	"syscall"
)

var errPacketCapability = errors.New("dormant packet socket capability not established")

// This is NOT a capture socket. Protocol zero receives no packets. No bind,
// membership, receive, transmit or promiscuous mode operation exists
// here. The proc entry precheck avoids deliberately requesting an absent
// subsystem; it is not a race-free guarantee against module autoload.
// Remains private until separately authorized physical capability testing.
func probeNativePacketCapability(ctx context.Context) error {
	return withDormantPacketSocket(ctx, func(int) error { return nil })
}

// The private callback may inspect or install a restrictive filter only.
// It does not receive an owned descriptor; this function always closes it.
func withDormantPacketSocket(ctx context.Context, inspect func(int) error) (err error) {
	if inspect == nil {
		return errPacketCapability
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	if info, e := os.Stat("/proc/net/packet"); e != nil || !info.Mode().IsRegular() {
		return errPacketCapability
	}
	fd, e := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0)
	if e != nil {
		return errors.Join(errPacketCapability, e)
	}
	defer func() {
		if e := syscall.Close(fd); e != nil {
			err = errors.Join(err, errPacketCapability, e)
		}
	}()
	if !dormantPacketSocket(fd) {
		return errPacketCapability
	}
	if e := inspect(fd); e != nil {
		return e
	}
	if !dormantPacketSocket(fd) {
		return errPacketCapability
	}
	return ctx.Err()
}

func dormantPacketSocket(fd int) bool {
	for _, o := range []struct{ opt, want int }{{syscall.SO_DOMAIN, syscall.AF_PACKET}, {syscall.SO_TYPE, syscall.SOCK_DGRAM}, {syscall.SO_PROTOCOL, 0}} {
		n, e := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, o.opt)
		if e != nil || n != o.want {
			return false
		}
	}
	addr, e := syscall.Getsockname(fd)
	sa, ok := addr.(*syscall.SockaddrLinklayer)
	return e == nil && ok && sa.Protocol == 0 && sa.Ifindex == 0
}
