package probe

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

var (
	lossRE = regexp.MustCompile(`([0-9]+(?:\.[0-9]+)?)%\s+packet loss`)
	rttRE  = regexp.MustCompile(`(?m)(?:round-trip|rtt)[^=]*=\s*([0-9.]+)/([0-9.]+)/([0-9.]+)`)
)

type PingStats struct {
	LossPercent float64 `json:"loss_percent"`
	MinMS       float64 `json:"min_ms"`
	AvgMS       float64 `json:"avg_ms"`
	MaxMS       float64 `json:"max_ms"`
	Target      string  `json:"target,omitempty"`
}

func (p PingStats) JitterMS() float64 { return p.MaxMS - p.MinMS }

func ParsePing(output string) (PingStats, error) {
	var stats PingStats
	loss := lossRE.FindStringSubmatch(output)
	if len(loss) != 2 {
		return stats, fmt.Errorf("packet-loss summary not found")
	}
	var err error
	stats.LossPercent, err = strconv.ParseFloat(loss[1], 64)
	if err != nil {
		return stats, fmt.Errorf("parse packet loss: %w", err)
	}

	rtt := rttRE.FindStringSubmatch(output)
	if len(rtt) != 4 {
		return stats, fmt.Errorf("rtt summary not found")
	}
	stats.MinMS, err = strconv.ParseFloat(rtt[1], 64)
	if err != nil {
		return stats, fmt.Errorf("parse min rtt: %w", err)
	}
	stats.AvgMS, err = strconv.ParseFloat(rtt[2], 64)
	if err != nil {
		return stats, fmt.Errorf("parse avg rtt: %w", err)
	}
	stats.MaxMS, err = strconv.ParseFloat(rtt[3], 64)
	if err != nil {
		return stats, fmt.Errorf("parse max rtt: %w", err)
	}
	return stats, nil
}

func FirstHealthy(ctx context.Context, runner systemio.Runner, iface string, targets []string, count, timeoutSec int) (PingStats, error) {
	var lastErr error
	for _, target := range targets {
		target = strings.TrimSpace(target)
		if target == "" {
			continue
		}
		args := []string{}
		if iface != "" {
			args = append(args, "-I", iface)
		}
		args = append(args, "-c", strconv.Itoa(count), "-W", strconv.Itoa(timeoutSec), target)
		out, runErr := runner.Run(ctx, "ping", args...)
		stats, parseErr := ParsePing(out)
		if runErr != nil {
			if parseErr != nil {
				lastErr = fmt.Errorf("%s: %v; %v", target, runErr, parseErr)
			} else {
				lastErr = fmt.Errorf("%s: %v", target, runErr)
			}
			continue
		}
		if parseErr != nil {
			lastErr = fmt.Errorf("%s: %v", target, parseErr)
			continue
		}
		stats.Target = target
		if stats.LossPercent == 0 {
			return stats, nil
		}
		lastErr = fmt.Errorf("%s: %.0f%% packet loss", target, stats.LossPercent)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no probe targets configured")
	}
	return PingStats{}, lastErr
}
