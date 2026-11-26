package probe

import (
	"fmt"
	"strconv"
)

// Observation accepts partial loss and recognizes a completed 100%-loss
// probe even when BusyBox omits RTT and exits nonzero.
func Observation(output string) (PingStats, error) {
	m := lossRE.FindStringSubmatch(output)
	if len(m) != 2 { return PingStats{}, fmt.Errorf("missing packet-loss summary") }
	loss, err := strconv.ParseFloat(m[1], 64)
	if err != nil || loss < 0 || loss > 100 { return PingStats{}, fmt.Errorf("invalid loss summary") }
	if loss == 100 { return PingStats{LossPercent:100}, nil }
	stats, err := ParsePing(output)
	if err != nil { return stats, err }
	if stats.MinMS > stats.AvgMS || stats.AvgMS > stats.MaxMS {
		return stats, fmt.Errorf("invalid RTT ordering")
	}
	return stats, nil
}
