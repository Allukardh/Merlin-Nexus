package doctor

// DiagnosticSummary deliberately omits raw addresses, identifiers, paths,
// commands, hook bodies, fingerprints and arbitrary error strings. This
// is a shareable overview, not a substitute for private diagnosis.
type DiagnosticSummary struct {
 Schema int `json:"schema"`
 DiscoveryComplete bool `json:"discovery_complete"`
 NativeAuditReady bool `json:"native_audit_ready"`
 SelectedDevices int `json:"selected_devices"`
 TunnelCount int `json:"tunnel_count"`
 WAN4Coverage bool `json:"wan4_coverage"`
 WAN6Coverage bool `json:"wan6_coverage"`
 State string `json:"state"`
 Journal string `json:"journal"`
 PartialMode string `json:"partial_mode,omitempty"`
 PartialDirection string `json:"partial_direction,omitempty"`
 Drift string `json:"drift"`
 Forwarding string `json:"forwarding"`
 IssueCount int `json:"issue_count"`
 ChecksPassed bool `json:"checks_passed"`
 PacketDeliveryVerified bool `json:"packet_delivery_verified"`
 ApplyEnabled bool `json:"apply_enabled"`
}
func Summarize(r Report)DiagnosticSummary{
 out:=DiagnosticSummary{Schema:1,DiscoveryComplete:r.Discovery.ObservationComplete,NativeAuditReady:r.Native.Ready,SelectedDevices:len(r.Discovery.Inventory.Hosts),TunnelCount:len(r.Discovery.Tunnels),WAN4Coverage:r.Discovery.WAN4.ReadOK&&r.Discovery.WAN4.Coverage,WAN6Coverage:r.Discovery.WAN6.ReadOK&&r.Discovery.WAN6.Coverage,State:"unknown",Journal:"unknown",Drift:"not_observed",Forwarding:"not_observed",IssueCount:len(r.Issues)}
 switch r.State{case "absent","idle","verified_file_shape":out.State=r.State}
 switch r.Journal{case "absent":out.Journal="absent";case "unknown","":default:out.Journal="pending"}
 if out.Journal=="pending"{
  switch r.PartialMode{case "restorable","forward_only":out.PartialMode=string(r.PartialMode)}
  if out.PartialMode!=""{switch r.PartialDirection{case "forward","reverse":out.PartialDirection=r.PartialDirection}}
 }
 if r.Drift!=nil{
  if r.Drift.Classification=="intact"{out.Drift="intact"}else{out.Drift="not_intact"}
 }
 if r.Forwarding!=nil{
  if r.Forwarding.Complete&&!r.Forwarding.ApplyEnabled{out.Forwarding="simulation_complete"}else{out.Forwarding="simulation_incomplete"}
 }
 out.ChecksPassed=r.ChecksPassed&&!r.ApplyEnabled&&out.DiscoveryComplete&&out.NativeAuditReady&&out.IssueCount==0&&out.State!="unknown"&&out.Journal=="absent"&&out.Drift!="not_intact"&&out.Forwarding!="simulation_incomplete"
 return out
}
