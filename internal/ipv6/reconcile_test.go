package ipv6

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

type fakeRunner struct{ values map[string]string }

func (f fakeRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	key := name + " " + strings.Join(args, " ")
	if x, ok := f.values[key]; ok {
		return x, nil
	}
	return "", fmt.Errorf("fake command not defined: %s", key)
}
func TestDetectBaseState(t *testing.T) {
	e := DefaultEngine(fakeRunner{values: map[string]string{
		"ip6tables -t filter -S FORWARD":    "-P FORWARD DROP\n-A FORWARD -j NWFF\n",
		"ip6tables -t mangle -S PREROUTING": "-P PREROUTING ACCEPT\n-A PREROUTING -i wgc1 -j MARK --set-xmark 0x1/0x1\n",
		"ip -6 rule show":                   "0: from all lookup local\n32766: from all lookup main\n",
	}})
	s, err := e.active(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if s != "" {
		t.Fatalf("unexpected slot %s", s)
	}
	r, err := e.checkPriorities(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(r) != 0 {
		t.Fatalf("unexpected reserved rules %+v", r)
	}
}
func TestRejectPriorityCollision(t *testing.T) {
	e := DefaultEngine(fakeRunner{values: map[string]string{
		"ip -6 rule show": "12101: from all lookup main\n32766: from all lookup main\n",
	}})
	if _, err := e.checkPriorities(context.Background()); err == nil {
		t.Fatal("foreign priority must be rejected")
	}
}
func TestRejectInconsistentSlot(t *testing.T) {
	e := DefaultEngine(fakeRunner{values: map[string]string{
		"ip6tables -t filter -S FORWARD":    "-A FORWARD -j MWG6FA\n",
		"ip6tables -t mangle -S PREROUTING": "-P PREROUTING ACCEPT\n",
	}})
	if _, err := e.active(context.Background()); err == nil {
		t.Fatal("split hook state must be refused")
	}
}
func TestRejectDoubleSlot(t *testing.T) {
	e := DefaultEngine(fakeRunner{values: map[string]string{
		"ip6tables -t filter -S FORWARD":    "-A FORWARD -j MWG6FA\n-A FORWARD -j MWG6FB\n",
		"ip6tables -t mangle -S PREROUTING": "-A PREROUTING -j MWG6MA\n-A PREROUTING -j MWG6MB\n",
	}})
	if _, err := e.active(context.Background()); err == nil {
		t.Fatal("dual slot must be refused")
	}
}
