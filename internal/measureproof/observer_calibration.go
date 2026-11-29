package measureproof

import "errors"

var errObserverCalibration = errors.New("positive observer calibration incomplete")

// ObserverCalibrationReport contains only closed outcomes and packet counts.
type ObserverCalibrationReport struct {
	Complete       bool   `json:"complete"`
	Issue          string `json:"issue,omitempty"`
	ConnectInvoked bool   `json:"connect_invoked"`
	Connected      bool   `json:"connected"`
	OutgoingSYN    uint32 `json:"outgoing_syn"`
	IncomingSYNACK uint32 `json:"incoming_synack"`
	Observed       uint32 `json:"observed"`
	KernelPackets  uint32 `json:"kernel_packets"`
	KernelDrops    uint32 `json:"kernel_drops"`
	StatsVerified  bool   `json:"stats_verified"`
}
