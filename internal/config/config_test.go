package config

import "testing"

func TestLegacyBalancedValid(t *testing.T) {
	p := LegacyBalanced()
	if err := p.Validate(); err != nil {
		t.Fatalf("LegacyBalanced().Validate() = %v", err)
	}
	if p.DefaultVPN != "wgc1" || p.SwitchMarginMS != 15 || p.CooldownSec != 600 {
		t.Fatalf("unexpected legacy-balanced defaults: %+v", p)
	}
}
