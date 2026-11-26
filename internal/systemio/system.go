package systemio

import (
	"context"
	"os/exec"
)

type Runner interface {
	Run(context.Context, string, ...string) (string, error)
}
type OSRunner struct{}

func (OSRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	b, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(b), err
}
