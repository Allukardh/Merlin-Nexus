package kernelrules

import "github.com/Allukardh/Merlin-Nexus/internal/routing"

// CapabilityLedgerPreview is deliberately not a live Ledger. It describes
// desired owned rules from a canonical capability projection. Prior is only
// an allocation input, not evidence that these rules exist in the kernel.
type CapabilityLedgerPreview struct {
	IPv4 []Rule
	IPv6 []Rule
}

func PreviewCapabilityLedger(p routing.CapabilityProjection, prior Ledger) (CapabilityLedgerPreview,error) {
	c,err:=p.Components()
	if err!=nil { return CapabilityLedgerPreview{},err }
	next,err:=buildLedger(c.IPv4Overrides,c.RoutedIPv6,prior)
	if err!=nil { return CapabilityLedgerPreview{},err }
	return CapabilityLedgerPreview{IPv4:next.IPv4,IPv6:next.IPv6},nil
}
