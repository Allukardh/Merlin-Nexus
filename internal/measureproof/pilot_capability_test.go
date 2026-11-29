package measureproof

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestCapabilityReport(t *testing.T) {
	for _, tc := range []struct {
		auditOK                 bool
		packet                  string
		baseline, socket, issue string
	}{{true, "verified", "verified", "verified", ""}, {false, "verified", "not_verified", "verified", "native environment"}, {true, "permission_denied", "verified", "not_verified", ""}, {false, "secret raw response", "not_verified", "not_verified", "native environment"}} {
		n, m := 0, 0
		r, e := capabilityReport(context.Background(), func(context.Context) (pilotAudit, error) {
			n++
			if tc.auditOK {
				return pilotAudit{[32]byte{1}, time.Now()}, nil
			}
			return pilotAudit{}, fmt.Errorf("%w: native environment", errPilotAudit)
		}, func(context.Context) string { m++; return tc.packet })
		if n != 1 || m != 1 || r.Baseline != tc.baseline || r.PacketSocket != tc.socket || r.BaselineIssue != tc.issue || (e == nil) != (tc.auditOK && tc.packet == "verified") {
			t.Fatal(r, e, n, m)
		}
		b, _ := json.Marshal(r)
		if strings.Contains(string(b), "secret") || strings.Contains(string(b), "digest") {
			t.Fatal(string(b))
		}
	}
}
func TestCapabilityReportSanitizedAndCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	r, e := capabilityReport(ctx, func(context.Context) (pilotAudit, error) {
		cancel()
		return pilotAudit{}, errors.New("private raw 2001:db8::1234")
	}, func(context.Context) string { t.Fatal("packet invoked after cancel"); return "verified" })
	b, _ := json.Marshal(r)
	if e == nil || r.PacketSocket != "not_run" || r.BaselineIssue != "incomplete_or_changed" || strings.Contains(string(b), "2001:") {
		t.Fatal(r, e)
	}
	r, e = capabilityReport(ctx, func(context.Context) (pilotAudit, error) {
		t.Fatal("audit invoked after cancel")
		return pilotAudit{}, nil
	}, func(context.Context) string { t.Fatal("packet invoked after cancel"); return "verified" })
	if e == nil || r.Baseline != "not_run" || r.PacketSocket != "not_run" {
		t.Fatal(r, e)
	}
}
