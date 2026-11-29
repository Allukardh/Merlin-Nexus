//go:build !linux || (!amd64 && !arm64)

package measureproof

import (
	"context"
	"testing"
)

func TestUnsupportedDormantCalibration(t *testing.T) {
	out, err := RunDormantCalibration(context.Background())
	if err != errDormantCalibration || out.PPP0 != "unsupported" || out.WGC1 != "unsupported" {
		t.Fatal(out, err)
	}
}
