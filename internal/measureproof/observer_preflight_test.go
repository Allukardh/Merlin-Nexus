package measureproof

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

type preflightReader func(context.Context, string, ...string) (string, error)

func (f preflightReader) Run(ctx context.Context, name string, args ...string) (string, error) {
	return f(ctx, name, args...)
}

func TestObserverPreflight(t *testing.T) {
	const (
		target    = "2606:4700:4700::1111"
		inventory = "7: wgc1: <UP> mtu 1420\n inet6 2001:db8::1234/64 scope global\n"
		route     = target + " from :: dev wgc1 src 2001:db8::1234 metric 0 pref medium\n"
	)
	for _, tc := range []struct {
		name, addr, bound, addrStatus, boundStatus string
	}{
		{"ready", inventory, route, "verified", "verified"},
		{"address_read_failed", "", route, "read_failed", "source_comparison_unavailable"},
		{"ineligible_source", strings.Replace(inventory, "scope global", "scope global tentative", 1), route, "identity_or_source_unverified", "source_comparison_unavailable"},
		{"ambiguous_source", inventory + " inet6 2001:db8::9876/64 scope global\n", route, "identity_or_source_unverified", "source_comparison_unavailable"},
		{"lookup_read_failed", inventory, "", "verified", "read_failed"},
		{"wrong_device", inventory, strings.Replace(route, "dev wgc1", "dev ppp0", 1), "verified", "route_unverified"},
		{"wrong_mark", inventory, strings.TrimSpace(route) + " mark 1", "verified", "route_unverified"},
		{"wrong_source", inventory, strings.Replace(route, "1234", "9876", 1), "verified", "source_mismatch"},
		{"unknown_route_syntax", inventory, strings.TrimSpace(route) + " nexthop dev ppp0", "verified", "route_unverified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads []string
			out, err := inspectObserverPreflight(context.Background(), preflightReader(func(_ context.Context, name string, args ...string) (string, error) {
				if name != "ip" {
					t.Fatal(name)
				}
				reads = append(reads, strings.Join(args, " "))
				switch reads[len(reads)-1] {
				case "-6 addr show dev wgc1":
					if tc.addr == "" {
						return "", errors.New("private address detail")
					}
					return tc.addr, nil
				case "-6 route get " + target + " mark 0 oif wgc1":
					if tc.bound == "" {
						return "", errors.New("private route detail")
					}
					return tc.bound, nil
				case "-6 route get " + target + " mark 0":
					return target + " dev ppp0 src 2001:db8::abcd", nil
				case "-6 route show table wgc1":
					return "2000::/3 dev wgc1 metric 0", nil
				default:
					t.Fatal(reads)
					return "", nil
				}
			}))
			if !slices.Equal(reads, []string{"-6 addr show dev wgc1", "-6 route get " + target + " mark 0 oif wgc1", "-6 route get " + target + " mark 0", "-6 route show table wgc1"}) {
				t.Fatal(reads)
			}
			want := ObserverPreflightReport{tc.name == "ready", tc.addrStatus, tc.boundStatus, "ppp0", TableCandidate}
			if out != want || out.Ready != (err == nil) || !out.Ready && err != errObserverPreflight {
				t.Fatal(out, err)
			}
		})
	}
}

func TestObserverPreflightCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out, err := inspectObserverPreflight(ctx, preflightReader(func(context.Context, string, ...string) (string, error) {
		t.Fatal("native read after initial cancellation")
		return "", nil
	}))
	if out != (ObserverPreflightReport{false, "not_run", "not_run", "not_run", TableUnknown}) || err != errObserverPreflight {
		t.Fatal(out, err)
	}
}
