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
