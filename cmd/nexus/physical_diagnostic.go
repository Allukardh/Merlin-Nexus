package main

import (
 "context"
 "errors"
 "io"
 "time"

 "github.com/Allukardh/Merlin-Nexus/internal/doctor"
 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

type hostCheckOutput struct {
 Host doctor.HostReport `json:"host"`
 Usage doctor.DiagnosticUsage `json:"usage"`
}
type doctorSummaryOutput struct {
 Summary doctor.DiagnosticSummary `json:"summary"`
 Usage doctor.DiagnosticUsage `json:"usage"`
}
func runHostCheck(args []string,stdout io.Writer)error{
 if len(args)!=0{return errors.New("usage: nexus host-check; passive metadata only")}
 start:=time.Now()
 host:=doctor.ReadHost()
 out:=hostCheckOutput{Host:host,Usage:doctor.MeasureDiagnostic(start)}
 if e:=emitPartialOperator(out,stdout);e!=nil{return errors.New("host-check output unavailable")}
 if !host.ExpectedARM64||!host.AllMetadataObserved||!out.Usage.Self.Observed{return errors.New("host-check incomplete or target architecture differs; inspect summary")}
 return nil
}

// Reuses exactly the existing read-only doctor path, not rank or a
// worker. Its output includes aggregate observations and process usage
// but does not include the private detailed diagnostic document.
func runDoctorSummary(args []string,stdout io.Writer)error{
 if len(args)!=0{return errors.New("usage: nexus doctor-summary; read-only diagnostic")}
 start:=time.Now()
 ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second)
 defer cancel()
 r:=doctor.Read(ctx,systemio.DiagnosticRunner{},doctor.DiagnosticFiles{},doctor.DefaultPaths(),time.Now().Unix())
 out:=doctorSummaryOutput{Summary:doctor.Summarize(r),Usage:doctor.MeasureDiagnostic(start)}
 if e:=emitPartialOperator(out,stdout);e!=nil{return errors.New("doctor-summary output unavailable")}
 if !out.Summary.ChecksPassed||!out.Usage.Self.Observed{return errors.New("doctor-summary incomplete or blocked; inspect summary")}
 return nil
}
