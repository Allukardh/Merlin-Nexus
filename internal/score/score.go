package score

const staleHandshakePenaltyMS = 50.0

func VPN(avgMS, jitterMS float64, handshakeAgeSec, handshakeMaxAgeSec int64) float64 {
	penalty := 0.0
	if handshakeAgeSec > handshakeMaxAgeSec {
		penalty = staleHandshakePenaltyMS
	}
	return avgMS + (jitterMS * 2) + penalty
}

func WAN(avgMS, jitterMS float64) float64 {
	return avgMS + (jitterMS * 2)
}
