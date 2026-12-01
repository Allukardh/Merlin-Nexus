package cycle

import (
 "fmt"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/health"
 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// prepareCapabilityBootstrap is only the pure initial planning boundary.
// It derives every selected device from current discovery, not a supplied
// canary subset. Native ownership and actual absent state must be observed
// separately under lock; no caller may persist or apply this proposal yet.
func prepareCapabilityBootstrap(p config.AdaptiveProfile, boot string, sample health.Sample, current discovery.Snapshot, now int64) (runtime.CapabilityRecord, firewall.Plan, error) {
 var zero runtime.CapabilityRecord
 var noPlan firewall.Plan
 if !freshIntent(current, now) || current.Inventory.IntentStatus != inventory.IntentSelected ||
  len(current.Inventory.Hosts) == 0 || !current.NeighborsRead ||
  !current.LinkInventoryRead || !current.WireGuardInventoryRead ||
  !current.WAN4.ReadOK || !current.WAN6.ReadOK {
  return zero, noPlan, fmt.Errorf("complete selected bootstrap inventory required")
 }
 if err := (kernelrules.Ledger{}).Verify(current.Rules4, current.Rules6); err != nil {
  return zero, noPlan, err
 }
 lan := firewall.LAN{Interface: "br0"}
 var err error
 lan.Local4, err = preflight.ConnectedPrefixes(current.WAN4.Raw, lan.Interface, true)
 if err != nil { return zero, noPlan, err }
 lan.Local6, err = preflight.ConnectedPrefixes(current.WAN6.Raw, lan.Interface, false)
 if err != nil { return zero, noPlan, err }
 links := map[string]bool{}
 for _, n := range current.Links { links[n] = true }
 if !links[lan.Interface] { return zero, noPlan, fmt.Errorf("bootstrap LAN absent") }
 var in routing.CapabilityInput
 var assignments []routing.Assignment
 var required []string
 seen := map[string]bool{}
 for _, h := range current.Inventory.Hosts {
  m, err := normalizedMAC(h.MAC)
  if err != nil { return zero, noPlan, err }
  if !links[h.Interface] { return zero, noPlan, fmt.Errorf("bootstrap base link absent") }
  a := routing.Assignment{IP: h.IPv4, MAC: m, Destination: h.Interface}
  assignments = append(assignments, a)
  in.Devices = append(in.Devices, routing.CapabilityRequest{Assignment: a, Base: h.Interface, IPv6: routing.IPv6Forward})
  if !seen[h.Interface] { required = append(required, h.Interface); seen[h.Interface] = true }
 }
 if err := initialInventory(current, current.IntentFingerprint, assignments, lan); err != nil {
  return zero, noPlan, err
 }
 // Strict dual-stack VPN ranking is shared with the legacy planner and
 // supports public WGC IPv6 coverage; WAN is not an initial destination.
 if _, err := health.FreshRanking(p, sample, current, now, 0, health.DefaultMaxAgeSec, required); err != nil {
  return zero, noPlan, err
 }
 fp, err := p.Fingerprint()
 if err != nil { return zero, noPlan, err }
 return runtime.PrepareInitialCapabilityRecord(boot, current.IntentFingerprint, p.Name, fp, in, lan, sample.Result.FinishedAt, now)
}
