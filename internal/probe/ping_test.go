package probe

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestParsePingBusyBox(t *testing.T) {
	out := `PING 1.1.1.1 (1.1.1.1): 56 data bytes
64 bytes from 1.1.1.1: seq=0 ttl=57 time=20.100 ms
64 bytes from 1.1.1.1: seq=1 ttl=57 time=22.200 ms
64 bytes from 1.1.1.1: seq=2 ttl=57 time=25.300 ms

--- 1.1.1.1 ping statistics ---
3 packets transmitted, 3 packets received, 0% packet loss
round-trip min/avg/max = 20.100/22.533/25.300 ms
`
	got, err := ParsePing(out)
	if err != nil {
		t.Fatalf("ParsePing() error = %v", err)
	}
	if got.LossPercent != 0 || got.MinMS != 20.1 || got.AvgMS != 22.533 || got.MaxMS != 25.3 {
		t.Fatalf("ParsePing() = %+v", got)
	}
	if got.JitterMS() < 5.19 || got.JitterMS() > 5.21 {
		t.Fatalf("JitterMS() = %v", got.JitterMS())
	}
}

func TestParsePingIPUtils(t *testing.T) {
	out := `3 packets transmitted, 3 received, 0% packet loss, time 2002ms
rtt min/avg/max/mdev = 10.100/11.200/12.300/0.500 ms
`
	got, err := ParsePing(out)
	if err != nil {
		t.Fatalf("ParsePing() error = %v", err)
	}
	if got.AvgMS != 11.2 {
		t.Fatalf("AvgMS = %v", got.AvgMS)
	}
}

type fakePingRunner struct {
	calls []string
}

func (f *fakePingRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	key := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, key)
	if strings.HasSuffix(key, "8.8.8.8") {
		return "3 packets transmitted, 0 packets received, 100% packet loss\n", errors.New("probe failed")
	}
	return "3 packets transmitted, 3 packets received, 0% packet loss\nround-trip min/avg/max = 10.000/12.000/14.000 ms\n", nil
}

func TestFirstHealthyFallsBackToSecondTarget(t *testing.T) {
	runner := &fakePingRunner{}
	got, err := FirstHealthy(context.Background(), runner, "wgc1", []string{"8.8.8.8", "1.1.1.1"}, 3, 1)
	if err != nil {
		t.Fatalf("FirstHealthy() error = %v", err)
	}
	if got.Target != "1.1.1.1" || len(runner.calls) != 2 {
		t.Fatalf("got=%+v calls=%v", got, runner.calls)
	}
}
