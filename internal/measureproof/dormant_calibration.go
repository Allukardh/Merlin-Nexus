package measureproof

import "errors"

var errDormantCalibration = errors.New("dormant filter calibration incomplete")

// Each result covers a fresh protocol-zero socket including its close.
type DormantCalibrationReport struct {
	PPP0 string `json:"ppp0"`
	WGC1 string `json:"wgc1"`
}
