package discovery

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/inventory"
)

type fakeRunner map[string]string

func (f fakeRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	k := name+" "+strings.Join(args, " ")
	if v, ok := f[k]; ok { return v, nil }
	return "", fmt.Errorf("unexpected command %s", k)
}

type fakeFiles struct { reads int; raw string }

func (f *fakeFiles) ReadFile(path string) ([]byte, error) {
	f.reads++
	if path == inventory.VPNDirectorPrimary { return []byte(f.raw), nil }
	return nil, errors.New("missing")
}

func TestReadSingleIntentAndDualFamilyTables(t *testing.T) {
	f := &fakeFiles{raw:"<1>Notebook>192.0.2.10>>WGC1"}
	r := fakeRunner{
		"nvram get dhcp_staticlist": "<02:00:00:00:00:10>192.0.2.10>Notebook",
		"ip -4 rule show": "0: from all lookup local\n32766: from all lookup main",
		"ip -6 rule show": "0: from all lookup local\n32766: from all lookup main",
		"ip -4 route show table main": "default dev ppp0",
		"ip -6 route show table main": "default via fe80::1 dev ppp0",
		"wg show interfaces": "wgc1",
		"wg show wgc1 latest-handshakes": "peer 123",
		"ip -4 route show table wgc1": "0.0.0.0/1 dev wgc1\n128.0.0.0/1 dev wgc1",
		"ip -6 route show table wgc1": "default dev wgc1",
	}
	s := Read(context.Background(), r, f, 150)
	if !s.ObservationComplete || s.ApplyEnabled || f.reads != 1 || len(s.IntentFingerprint) != 64 ||
		len(s.Inventory.Hosts) != 1 || len(s.Tunnels) != 1 || !s.Tunnels[0].IPv4.Coverage || !s.Tunnels[0].IPv6.Coverage {
		t.Fatalf("snapshot=%+v reads=%d", s, f.reads)
	}
	r["ip -6 route show table wgc1"] = "::/1 dev wgc1"
	s = Read(context.Background(), r, f, 151)
	if s.Tunnels[0].IPv6.Coverage { t.Fatal("half default accepted") }
	r["ip -6 route show table main"] = "default dev ppp0\ndefault dev eth0"
	s = Read(context.Background(), r, f, 152)
	if s.ObservationComplete || s.WAN6.Coverage { t.Fatal("ambiguous WAN accepted") }
}

func TestInvalidIntentAndMissingCommandsNeverClaimComplete(t *testing.T) {
	f := &fakeFiles{raw:"<1>Invalid>192.0.2.0/24>>WGC1"}
	s := Read(context.Background(), fakeRunner{}, f, 10)
	if s.ObservationComplete || s.ApplyEnabled || len(s.Issues) == 0 || f.reads != 1 {
		t.Fatalf("snapshot=%+v", s)
	}
}
