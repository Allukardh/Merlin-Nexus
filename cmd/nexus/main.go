package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Allukardh/Merlin-Nexus/internal/config"
	"github.com/Allukardh/Merlin-Nexus/internal/discovery"
	"github.com/Allukardh/Merlin-Nexus/internal/health"
	"github.com/Allukardh/Merlin-Nexus/internal/probe"
	"github.com/Allukardh/Merlin-Nexus/internal/measureproof"
	"github.com/Allukardh/Merlin-Nexus/internal/doctor"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

var version = "0.1.0-dev"
var commit = "unknown"

func emit(v any) error {
	e := json.NewEncoder(os.Stdout)
	e.SetIndent("", "  ")
	return e.Encode(v)
}

func decode(r io.Reader, v any) error {
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	var trailing any
	if err := d.Decode(&trailing); err != io.EOF {
		return errors.New("unexpected trailing JSON")
	}
	return nil
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: nexus version | inspect | doctor | host-check | doctor-summary | r2-marked-tcp --confirm | r3-cell --confirm IFACE ENDPOINT | r4-pilot-capability --confirm | r4-dormant-calibration --confirm | r4-observer-calibration --confirm | rank [--profile NAME] | profile list | profile show NAME | plan --input FILE [--profile NAME | --profile-file FILE] | partial-review --input FILE|- --fingerprint SHA256 | partial-options --input FILE|- --fingerprint SHA256 | partial-prepare-confirmation (explicit operation and acknowledgements); offline preview only")
	}
	switch args[0] {
	case "version":
		if len(args) != 1 {
			return errors.New("usage: nexus version")
		}
		return emit(map[string]string{"version": version, "commit": commit, "stage": "offline-preview"})
	case "inspect":
		if len(args) != 1 {
			return errors.New("usage: nexus inspect")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		snap := discovery.Read(ctx, systemio.DiagnosticRunner{}, doctor.DiagnosticFiles{}, time.Now().Unix())
		if err := emit(snap); err != nil {
			return err
		}
		if !snap.ObservationComplete {
			return errors.New("incomplete read-only discovery; inspect issues")
		}
		return nil
	case "host-check":
		return runHostCheck(args[1:], os.Stdout)
	case "doctor-summary":
		return runDoctorSummary(args[1:], os.Stdout)
	case "doctor":
		if len(args)!=1{return errors.New("usage: nexus doctor")}
		ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second)
		defer cancel()
		out:=doctor.Read(ctx,systemio.DiagnosticRunner{},doctor.DiagnosticFiles{},doctor.DefaultPaths(),time.Now().Unix())
		if err:=emit(out);err!=nil{return err}
		if !out.ChecksPassed{return errors.New("diagnostic checks incomplete or blocked; inspect issues")}
		return nil
	case "r2-marked-tcp":
        if len(args)!=2 || args[1]!="--confirm" {return errors.New("usage: nexus r2-marked-tcp --confirm")}
        ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second)
        defer cancel()
        out,err:=probe.RunR2(ctx)
        if e:=emit(out);e!=nil{return e}
        return err
	case "r3-cell":
		if len(args)!=4 || args[1]!="--confirm" {return errors.New("usage: nexus r3-cell --confirm IFACE cloudflare|google")}
		ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second)
		defer cancel()
		out,err:=probe.RunR3Cell(ctx,args[2],args[3])
		if e:=emit(out);e!=nil{return e}
		return err
	case "r4-pilot-capability":
		return runPilotCapability(args[1:], os.Stdout, measureproof.RunPilotCapability)
	case "r4-dormant-calibration":
		return runConfirmedDiagnostic("r4-dormant-calibration", args[1:], os.Stdout, measureproof.RunDormantCalibration)
	case "r4-observer-calibration":
		return runConfirmedDiagnostic("r4-observer-calibration", args[1:], os.Stdout, measureproof.RunObserverCalibration)
	case "rank":
		f := flag.NewFlagSet("rank", flag.ContinueOnError)
		name := f.String("profile", "balanced", "built-in profile")
		tcp := f.Bool("corroborate",false,"optional bound TCP comparison on ICMP loss")
		if err := f.Parse(args[1:]); err != nil { return err }
		if f.NArg() != 0 { return errors.New("unexpected rank argument") }
		p, err := config.Adaptive(*name)
		if err != nil { return err }
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		runner := systemio.FirmwareRunner{}
		snap := discovery.Read(ctx, runner, systemio.OSFileReader{}, time.Now().Unix())
		if !snap.ObservationComplete {
			if err := emit(snap); err != nil { return err }
			return errors.New("incomplete discovery; refusing live probes")
		}
		if *tcp {
			out,err:=health.MeasureWithTCP(ctx,runner,probe.BoundTCP{},p,snap,time.Now);if err!=nil{return err}
			cur:=discovery.Read(ctx,runner,systemio.OSFileReader{},time.Now().Unix())
			out.Ranking,err=health.FreshRanking(p,health.Sample{Snapshot:snap,Result:out},cur,time.Now().Unix(),0,health.DefaultMaxAgeSec,nil)
			if err!=nil{return err};return emit(out)
		}
		out, err := health.Measure(ctx, runner, p, snap, time.Now)
		if err != nil { return err }
		return emit(out)
	case "profile":
		if len(args) == 2 && args[1] == "list" {
			return emit([]string{"balanced", "performance", "stability", "custom (JSON via --profile-file)"})
		}
		if len(args) == 3 && args[1] == "show" {
			p, err := config.Adaptive(args[2])
			if err != nil {
				return err
			}
			return emit(p)
		}
	case "partial-review":
		return runPartialReview(args[1:], os.Stdin, os.Stdout)
	case "partial-options":
		return runPartialOptions(args[1:], os.Stdin, os.Stdout)
	case "partial-prepare-confirmation":
		return runPartialPrepare(args[1:], os.Stdin, os.Stdout)
	case "plan":
		f := flag.NewFlagSet("plan", flag.ContinueOnError)
		input := f.String("input", "", "JSON observations file (or - for stdin)")
		name := f.String("profile", "balanced", "built-in profile")
		custom := f.String("profile-file", "", "custom adaptive profile JSON")
		if err := f.Parse(args[1:]); err != nil {
			return err
		}
		if *input == "" || f.NArg() != 0 {
			return errors.New("plan requires --input; no live probing or apply")
		}
		p, err := config.Adaptive(*name)
		if *custom != "" {
			if *name != "balanced" {
				return errors.New("choose --profile or --profile-file")
			}
			file, openErr := os.Open(*custom)
			if openErr != nil {
				return openErr
			}
			defer file.Close()
			p = config.AdaptiveProfile{}
			err = decode(file, &p)
		}
		if err != nil {
			return err
		}
		var r io.Reader = os.Stdin
		if *input != "-" {
			file, err := os.Open(*input)
			if err != nil {
				return err
			}
			defer file.Close()
			r = file
		}
		var in routing.Input
		if err := decode(r, &in); err != nil {
			return err
		}
		out, err := routing.Build(p, in)
		if err != nil {
			return err
		}
		return emit(out)
	}
	return fmt.Errorf("unsupported command %q in offline preview", args[0])
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}
