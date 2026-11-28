package measureproof

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

type cycleFake struct {
	*envReader
	c      cycleCell
	events []string
	active bool
	fault  string
	cancel context.CancelFunc
}

func cycleFixture(iface, endpoint string) *cycleFake {
	c, _ := makeCycleCell(iface, endpoint)
	r := nativeFixture(iface)
	if iface != "ppp0" && iface != "wgc1" {
		for k, v := range r.reads {
			if strings.HasPrefix(k, "wg show wgc1 ") || k == "ip -6 route show table wgc1" {
				delete(r.reads, k)
				r.reads[strings.Replace(k, "wgc1", iface, 1)] = strings.ReplaceAll(v, "dev wgc1", "dev "+iface)
			}
		}
	}
	return &cycleFake{envReader: r, c: c}
}
func (d *cycleFake) Run(ctx context.Context, name string, args ...string) (string, error) {
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	k := name + " " + strings.Join(args, " ")
	if k == "cat /proc/sys/kernel/random/boot_id" {
		d.events = append(d.events, "boot")
	}
	if k == "ip -6 rule show" && d.active {
		p := "from all to " + d.c.target.Addr().String() + " fwmark 0x40000000 iif lo "
		return "0: from all lookup local\n10000: " + p + "lookup " + d.c.iface + "\n10001: " + p + "prohibit\n32766: from all lookup main", nil
	}
	if len(args) >= 6 && name == "ip" && args[1] == "route" && args[2] == "get" {
		dev, source := "ppp0", "2001:db8::1"
		if d.c.iface == "ppp0" {
			source = "2001:db8::2"
		}
		if args[5] == "0x40000000" && d.active {
			dev, source = d.c.iface, "2001:db8::2"
			if d.fault == "route-source" || d.fault == "postflight" && slices.Contains(d.events, "dial") {
				source = "2001:db8::3"
			}
		}
		if d.fault == "baseline-route" && slices.Contains(d.events, "restore") {
			source = "2001:db8::4"
		}
		return args[3] + " from :: dev " + dev + " src " + source + " metric 1024\n cache", nil
	}
	return d.envReader.Run(ctx, name, args...)
}
func (d *cycleFake) stage(ctx context.Context, c cycleCell) error {
	d.events = append(d.events, "stage")
	if ctx.Err() != nil || c != d.c || c.mark == 0 || d.active {
		return errors.New("invalid stage")
	}
	d.active = true
	if d.fault == "stage" {
		return errors.New("partial stage")
	}
	return nil
}
func (d *cycleFake) restore(ctx context.Context, c cycleCell) error {
	d.events = append(d.events, "restore")
	if ctx.Err() != nil || c != d.c || !d.active || d.fault == "restore" {
		return errors.New("uncertain restoration")
	}
	d.active = false
	if d.fault == "drift" {
		d.reads["ip -4 route show table main"] += "\n192.0.2.0/24 dev ppp0"
	}
	if d.fault == "residual" {
		d.reads["ip -6 rule show"] += "\n10001: from all prohibit"
	}
	return nil
}
func (d *cycleFake) dial(ctx context.Context, c cycleCell, src netip.Addr, index uint32) (cycleDial, error) {
	d.events = append(d.events, "dial")
	if ctx.Err() != nil || c != d.c || src.String() != "2001:db8::2" || index != 17 || d.active != (c.mark != 0) {
		return cycleDial{}, errors.New("dial scope")
	}
	r := cycleDial{c, src, index, TCPConnected, time.Millisecond}
	switch d.fault {
	case "timeout":
		r.status = TCPTimeout
	case "refused":
		r.status = TCPRefused
	case "receipt-source":
		r.source = netip.MustParseAddr("2001:db8::3")
	case "receipt-index":
		r.ifindex++
	case "receipt-mark":
		r.cell.mark ^= 1
	case "elapsed":
		r.elapsed = time.Second
	case "close-uncertain":
		return cycleDial{}, errSocketUncertain
	case "dial-error":
		return r, errors.New("socket uncertain")
	case "cancel":
		d.cancel()
	}
	return r, nil
}
func cycleTestClock() func() time.Time { return nativeClock(time.Unix(1000, 0)) }
func TestCycleMatrix(t *testing.T) {
	for _, iface := range []string{"ppp0", "wgc1", "wgc2", "wgc3", "wgc4", "wgc5"} {
		for _, endpoint := range []string{"cloudflare", "google"} {
			t.Run(iface+"/"+endpoint, func(t *testing.T) {
				d := cycleFixture(iface, endpoint)
				b, e := runCycle(context.Background(), d, iface, endpoint, cycleTestClock())
				if e != nil || !b.valid || d.active {
					t.Fatalf("%v %v", b.valid, e)
				}
				want := []string{"boot", "boot", "dial", "boot", "boot"}
				if iface != "ppp0" {
					want = []string{"boot", "boot", "stage", "dial", "restore", "boot", "boot"}
				}
				if !slices.Equal(d.events, want) {
					t.Fatal(d.events)
				}
				if got := AssessBoundTCP(b, b.environment, b.environment.at, time.Minute); got.Status != TCPConnected || got.ConnectedElapsed == nil || *got.ConnectedElapsed != time.Millisecond {
					t.Fatal(got)
				}
			})
		}
	}
}
func TestCycleOutcomeAndRollback(t *testing.T) {
	for _, tc := range []struct {
		fault string
		want  error
		dial  bool
	}{{"timeout", nil, true}, {"refused", nil, true}, {"stage", errCycleIncomplete, false}, {"route-source", errCycleIncomplete, false}, {"postflight", errCycleIncomplete, true}, {"receipt-source", errCycleIncomplete, true}, {"receipt-index", errCycleIncomplete, true}, {"receipt-mark", errCycleIncomplete, true}, {"elapsed", errCycleIncomplete, true}, {"dial-error", errCycleIncomplete, true}, {"cancel", errCycleIncomplete, true}, {"restore", errCycleUncertain, true}, {"drift", errCycleUncertain, true}, {"residual", errCycleUncertain, true}, {"baseline-route", errCycleUncertain, true}} {
		t.Run(tc.fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			d := cycleFixture("wgc1", "cloudflare")
			d.fault = tc.fault
			d.cancel = cancel
			b, e := runCycle(ctx, d, "wgc1", "cloudflare", cycleTestClock())
			if !errors.Is(e, tc.want) || b.valid != (tc.want == nil) || slices.Contains(d.events, "dial") != tc.dial || !slices.Contains(d.events, "restore") {
				t.Fatalf("valid=%v err=%v events=%v", b.valid, e, d.events)
			}
			if tc.fault != "restore" && d.active {
				t.Fatal("still active")
			}
			if b.valid {
				a := AssessBoundTCP(b, b.environment, b.environment.at, time.Minute)
				if string(a.Status) != tc.fault || a.ConnectedElapsed != nil {
					t.Fatal(a)
				}
			}
		})
	}
}
func TestCycleRefusesBeforeStage(t *testing.T) {
	d := cycleFixture("wgc1", "cloudflare")
	for _, v := range [][2]string{{"wgc6", "google"}, {"wgc1", "arbitrary"}} {
		if b, e := runCycle(context.Background(), d, v[0], v[1], cycleTestClock()); e == nil || b.valid || len(d.events) != 0 {
			t.Fatal("bad scope accepted")
		}
	}
	d.reads["ip -6 rule show"] += "\n99: from all lookup foreign"
	if b, e := runCycle(context.Background(), d, "wgc1", "cloudflare", cycleTestClock()); e == nil || b.valid || slices.Contains(d.events, "stage") {
		t.Fatal("foreign baseline accepted")
	}
}
func TestCycleRouteGrammar(t *testing.T) {
	a := netip.MustParseAddr("2606:4700:4700::1111")
	good := a.String() + " from :: dev wgc1 src 2001:db8::2 metric 1024 mark 0x40000000\n cache"
	if src, ok := cycleRouteSource(good, a, "wgc1", 0x40000000); !ok || src.String() != "2001:db8::2" {
		t.Fatal("valid route refused")
	}
	for _, raw := range []string{strings.Replace(good, "wgc1", "wgc2", 1), strings.Replace(good, "src 2001:db8::2", "", 1), strings.Replace(good, "0x40000000", "0x1", 1), strings.Replace(good, "from ::", "from 2001:db8::4", 1), good + " dev wgc1", "unreachable " + good, good + "\nextra", strings.Replace(good, "metric 1024", "nexthop 1", 1), strings.Replace(good, "2001:db8::2", "fe80::1", 1)} {
		if _, ok := cycleRouteSource(raw, a, "wgc1", 0x40000000); ok {
			t.Fatalf("accepted %q", raw)
		}
	}
}

func TestCycleUncertainSocketRetainsProtection(t *testing.T) {
	for _, iface := range []string{"wgc1", "ppp0"} {
		d := cycleFixture(iface, "google")
		d.fault = "close-uncertain"
		b, e := runCycle(context.Background(), d, iface, "google", cycleTestClock())
		if b.valid || !errors.Is(e, errCycleUncertain) || slices.Contains(d.events, "restore") || d.active != (iface != "ppp0") {
			t.Fatal(iface, b.valid, e, d.events)
		}
	}
}
