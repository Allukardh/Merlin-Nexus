package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/measureproof"
)

func TestPilotFirewallDiagnosticCLI(t *testing.T) {
	const cmd = "r4-pilot-firewall"
	for _, args := range [][]string{nil, {"--confirm=true"}, {"--confirm","--install"}, {"--confirm","wgc2"}, {"--help"}} {
		if e := run(append([]string{cmd}, args...)); e == nil || e.Error() != "usage: nexus "+cmd+" --confirm" {
			t.Fatal(args,e)
		}
	}
	var b bytes.Buffer
	want := errors.New("incomplete")
	n:=0
	e := runConfirmedDiagnostic(cmd, []string{"--confirm"}, &b, func(ctx context.Context)(measureproof.PilotFirewallReport,error){
		n++
		if _, ok := ctx.Deadline(); !ok { t.Fatal("no deadline") }
		return measureproof.PilotFirewallReport{Listing:"stable",Matches:"unverified"},want
	})
	if e!=want || n!=1 || !strings.Contains(b.String(),`"matches": "unverified"`) { t.Fatal(e,n,b.String()) }
}
