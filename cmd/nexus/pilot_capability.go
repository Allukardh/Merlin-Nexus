package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/Allukardh/Merlin-Nexus/internal/measureproof"
)

func runPilotCapability(args []string, w io.Writer, diagnose func(context.Context) (measureproof.PilotCapabilityReport, error)) error {
	return runConfirmedDiagnostic("r4-pilot-capability", args, w, diagnose)
}

func runConfirmedDiagnostic[T any](command string, args []string, w io.Writer, diagnose func(context.Context) (T, error)) error {
	if len(args) != 1 || args[0] != "--confirm" {
		return errors.New("usage: nexus " + command + " --confirm")
	}
	if w == nil || diagnose == nil {
		return errors.New("pilot diagnostic unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	out, err := diagnose(ctx)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if e := enc.Encode(out); e != nil {
		return e
	}
	return err
}
