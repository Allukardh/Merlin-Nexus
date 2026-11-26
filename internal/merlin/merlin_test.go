package merlin

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/config"
	"github.com/Allukardh/Merlin-Nexus/internal/decision"
)

type fakeRunner struct{ values map[string]string }

func (f fakeRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	key := name + " " + strings.Join(args, " ")
	v, ok := f.values[key]
	if !ok {
		return "", fmt.Errorf("missing fake command: %s", key)
	}
	if strings.HasPrefix(v, "ERR:") {
		return strings.TrimPrefix(v, "ERR:"), errors.New("fake error")
	}
	return v, nil
}

type fakeFiles map[string]string

func (f fakeFiles) ReadFile(path string) ([]byte, error) {
	v, ok := f[path]
	if !ok {
		return nil, errors.New("not found")
	}
	return []byte(v), nil
}

func healthyPing(avg string) string {
	return "3 packets transmitted, 3 packets received, 0% packet loss\nround-trip min/avg/max = 10.000/" + avg + "/20.000 ms\n"
}

func TestInspectAndPlanRealShape(t *testing.T) {
	now := int64(2_000_000)
	r := fakeRunner{values: map[string]string{
		"nvram get productid":            "RT-AX88U_PRO\n",
		"nvram get firmver":              "3.0.0.6\n",
		"nvram get buildno":              "3006\n",
		"nvram get extendno":             "102.x\n",
		"ip -4 rule show":                "0: from all lookup local\n11210: from 192.0.2.44 lookup wgc2\n32766: from all lookup main\n",
		"wg show interfaces":             "wgc1 wgc2\n",
		"wg show wgc1 latest-handshakes": fmt.Sprintf("peer %d\n", now-20),
		"wg show wgc2 latest-handshakes": fmt.Sprintf("peer %d\n", now-20),
		"ip -4 route show table wgc1":    "default dev wgc1\n",
		"ip -4 route show table wgc2":    "default dev wgc2\n",
		"ip link show ppp0":              "ERR:no ppp0",
		"nvram get wan0_ifname":          "eth0\n",
		"ip link show eth0":              "2: eth0: <UP>\n",
		"ping -I eth0 -c 3 -W 1 8.8.8.8": healthyPing("35.000"),
		"ping -I wgc1 -c 3 -W 1 8.8.8.8": healthyPing("30.000"),
		"ping -I wgc2 -c 3 -W 1 8.8.8.8": healthyPing("12.000"),
	}}
	files := fakeFiles{VPNDirectorPrimary: "<1>Managed>192.0.2.44>>WGC1"}

	snap := Inspect(context.Background(), r, files)
	if snap.WANInterface != "eth0" || len(snap.ManagedDevices) != 1 || len(snap.WireGuard) != 2 {
		t.Fatalf("Inspect() = %+v", snap)
	}

	plan := BuildPlan(context.Background(), r, files, config.LegacyBalanced(), now)
	if len(plan.Devices) != 1 {
		t.Fatalf("devices = %d", len(plan.Devices))
	}
	dev := plan.Devices[0]
	if dev.CurrentVPN != "wgc2" || !strings.HasPrefix(dev.CurrentSource, "ip_rule:") {
		t.Fatalf("current resolution = %+v", dev)
	}
	if dev.Decision.Action != decision.ActionNone {
		t.Fatalf("decision = %+v; current wgc2 should remain best", dev.Decision)
	}

	doc := Diagnose(context.Background(), r, files, config.LegacyBalanced(), now)
	if !doc.OK {
		t.Fatalf("Diagnose() = %+v", doc)
	}
}

func TestCurrentFallsBackToVPNDirectorBaseWithoutOverride(t *testing.T) {
	dev := Device{BaseInterface: "wgc1"}
	mode, current, source := currentForDevice(dev)
	if mode != decision.ModeVPN || current != "wgc1" || source != "vpn_director_base" {
		t.Fatalf("got mode=%s current=%s source=%s", mode, current, source)
	}
}
