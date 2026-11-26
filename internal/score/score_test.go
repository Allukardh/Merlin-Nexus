package score

import "testing"

func TestVPN(t *testing.T) {
	tests := []struct {
		name            string
		avgMS           float64
		jitterMS        float64
		handshakeAgeSec int64
		maxAgeSec       int64
		want            float64
	}{
		{name: "fresh handshake", avgMS: 20, jitterMS: 3, handshakeAgeSec: 30, maxAgeSec: 180, want: 26},
		{name: "boundary is fresh", avgMS: 20, jitterMS: 3, handshakeAgeSec: 180, maxAgeSec: 180, want: 26},
		{name: "stale handshake penalty", avgMS: 20, jitterMS: 3, handshakeAgeSec: 181, maxAgeSec: 180, want: 76},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := VPN(tt.avgMS, tt.jitterMS, tt.handshakeAgeSec, tt.maxAgeSec); got != tt.want {
				t.Fatalf("VPN() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestWAN(t *testing.T) {
	if got, want := WAN(30, 4), 38.0; got != want {
		t.Fatalf("WAN() = %v, want %v", got, want)
	}
}
