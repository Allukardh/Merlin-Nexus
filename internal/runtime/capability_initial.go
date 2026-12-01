package runtime

import (
 "fmt"
 "slices"

 "github.com/Allukardh/Merlin-Nexus/internal/decision"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
)

// PrepareInitialCapabilityRecord constructs the proposed first schema-2
// record and detached full-scope firewall plan. There is no invented prior
// record/digest, no adaptive switch and no inherited history. The caller
// must independently establish complete selected inventory, fresh base
// health, actual absence and live ownership under the shared lock before
// execution. This pure constructor never reads or writes a file or kernel.
func PrepareInitialCapabilityRecord(boot, intent, profile, fingerprint string, in routing.CapabilityInput, lan firewall.LAN, sample, now int64) (CapabilityRecord, firewall.Plan, error) {
 var zero CapabilityRecord
 var noPlan firewall.Plan
 if sample <= 0 || now < sample || len(lan.Local4) == 0 || len(lan.Local6) == 0 {
  return zero, noPlan, fmt.Errorf("initial sample and connected LAN required")
 }
 p, err := routing.ProjectCapabilities(in)
 if err != nil { return zero, noPlan, err }
 canonical, err := canonicalCapabilityInput(p)
 if err != nil { return zero, noPlan, err }
 if len(canonical.Devices) == 0 { return zero, noPlan, fmt.Errorf("initial selected inventory required") }
 states := make(map[string]decision.AdaptiveState, len(canonical.Devices))
 for _, d := range canonical.Devices {
  if d.Destination != d.Base || d.IPv6 != routing.IPv6Forward {
   return zero, noPlan, fmt.Errorf("initial capability must use native dual-stack VPN base")
  }
  states[d.IP] = decision.AdaptiveState{}
 }
 l, err := kernelrules.PreviewCapabilityLedger(p, kernelrules.Ledger{})
 if err != nil { return zero, noPlan, err }
 if len(l.IPv4) != 0 { return zero, noPlan, fmt.Errorf("initial IPv4 override not permitted") }
 // Do not share mutable slices with the caller or between plan and record.
 lan.Local4, lan.Local6 = slices.Clone(lan.Local4), slices.Clone(lan.Local6)
 plan, err := firewall.BuildInitialCapability(p, lan)
 if err != nil { return zero, noPlan, err }
 chains, err := capabilityFinalChains(p, lan, "A")
 if err != nil { return zero, noPlan, err }
 for _, c := range plan.Temporary {
  if err = c.Validate(); err != nil { return zero, noPlan, err }
 }
 r := CapabilityRecord{
  Schema: CapabilityRecordSchema, Kind: capabilityRecordKind, BootID: boot,
  IntentFingerprint: intent, Profile: profile, ProfileFingerprint: fingerprint,
  CommittedUnix: now, LastSampleUnix: sample, Slot: "A", Input: canonical,
  LAN: lan, Ledger: kernelrules.Ledger{IPv4: l.IPv4, IPv6: l.IPv6},
  Chains: chains, Decisions: states,
 }
 if _, err = EncodeCapabilityRecord(r); err != nil { return zero, noPlan, err }
 return r, plan, nil
}
