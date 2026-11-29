package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/measureproof"
)

func TestPilotCapabilityCLI(t *testing.T) {
	n := 0
	diagnostic := func(ctx context.Context) (measureproof.PilotCapabilityReport, error) {
		n++
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("no deadline")
		}
		return measureproof.PilotCapabilityReport{Baseline: "not_verified", PacketSocket: "verified"}, errors.New("not fully verified")
	}
	var b bytes.Buffer
	for _, args := range [][]string{nil, {"--help"}, {"--confirm", "wgc2"}, {"--confirm", "--capture"}, {"--confirm=true"}} {
		if e := runPilotCapability(args, &b, diagnostic); e == nil || n != 0 || b.Len() != 0 {
			t.Fatal(args, e, n, b.String())
		}
	}
	if e := runPilotCapability([]string{"--confirm"}, &b, diagnostic); e == nil || n != 1 || !strings.Contains(b.String(), `"packet_socket": "verified"`) {
		t.Fatal(e, n, b.String())
	}
}

func TestDormantCalibrationCLI(t *testing.T) {
	const command = "r4-dormant-calibration"
	for _, args := range [][]string{nil, {"--confirm=true"}, {"--confirm", "ppp0"}, {"--confirm", "--capture"}} {
		err := run(append([]string{command}, args...))
		if err == nil || err.Error() != "usage: nexus "+command+" --confirm" {
			t.Fatal(args, err)
		}
	}
	var b bytes.Buffer
	failed := errors.New("incomplete")
	err := runConfirmedDiagnostic(command, []string{"--confirm"}, &b, func(ctx context.Context) (measureproof.DormantCalibrationReport, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("missing deadline")
		}
		return measureproof.DormantCalibrationReport{PPP0: "verified", WGC1: "socket_unverified"}, failed
	})
	if err != failed || b.String() != "{\n  \"ppp0\": \"verified\",\n  \"wgc1\": \"socket_unverified\"\n}\n" {
		t.Fatal(err, b.String())
	}
}

func TestObserverCalibrationRequiresExactConfirmation(t *testing.T) {
	const command = "r4-observer-calibration"
	for _, args := range [][]string{nil, {"--confirm=true"}, {"--confirm", "ppp0"}, {"--confirm", "google"}, {"--confirm", "--mark"}} {
		err := run(append([]string{command}, args...))
		if err == nil || err.Error() != "usage: nexus "+command+" --confirm" {
			t.Fatal(args, err)
		}
	}
}
