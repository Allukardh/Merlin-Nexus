//go:build linux && (amd64 || arm64)

package measureproof

import (
	"context"
	"errors"
	"net"
	"reflect"
	"testing"
)

func TestDormantCalibration(t *testing.T) {
	for _, tc := range []struct {
		name, wan, tunnel string
		indexes []int
	}{
		{"success", "verified", "verified", []int{3, 7}},
		{"down", "interface_unverified", "verified", []int{7}},
		{"renamed", "interface_unverified", "verified", []int{7}},
		{"replaced", "interface_unverified", "verified", []int{3, 7}},
		{"close_error", "socket_unverified", "verified", []int{3, 7}},
		{"cancel_after_open", "incomplete", "not_run", []int{3}},
		{"cancel_before", "not_run", "not_run", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.name == "cancel_before" {
				cancel()
			}
			var probes []int
			lookup := func(name string) (*net.Interface, error) {
				if ctx.Err() != nil && tc.name == "cancel_before" {
					t.Fatal("lookup after initial cancellation")
				}
				iface := &net.Interface{Name: name, Index: 3, Flags: net.FlagUp}
				switch name {
				case "ppp0":
					switch tc.name {
					case "down":
						iface.Flags = 0
					case "renamed":
						iface.Name = "other"
					case "replaced":
						if len(probes) > 0 {
							iface.Index++
						}
					}
				case "wgc1":
					iface.Index = 7
				default:
					t.Fatal(name)
				}
				return iface, nil
			}
			probe := func(_ context.Context, index int) error {
				probes = append(probes, index)
				if index == 3 {
					switch tc.name {
					case "close_error":
						return errors.New("private socket close detail")
					case "cancel_after_open":
						cancel()
					}
				}
				return nil
			}
			out, err := calibrateDormant(ctx, lookup, probe)
			if out.PPP0 != tc.wan || out.WGC1 != tc.tunnel || !reflect.DeepEqual(probes, tc.indexes) {
				t.Fatal(out, err, probes)
			}
			if tc.name == "success" && err != nil || tc.name != "success" && err != errDormantCalibration {
				t.Fatal(err)
			}
		})
	}
}
