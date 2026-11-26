package ipv6

import (
	"context"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/inventory"
)

func TestFullNativeFirewallParentRebuildReappliesOwnedRules(t *testing.T) {
	router := newMockRouter()
	engine := DefaultEngine(router)
	ctx := context.Background()
	hosts := targetsFor(t, inventory.Host{
		IPv4: "192.0.2.43", MAC: "02:00:00:00:00:43", Interface: "wgc1",
	})
	if err := engine.Apply(ctx, hosts); err != nil {
		t.Fatal(err)
	}
	// A native rebuild can remove both parent jumps and module-owned chains,
	// while retaining the custom ip -6 policy. The Go event hook should
	// restore its owned objects without touching the firmware-owned entries.
	router.chains["filter"]["FORWARD"] = []string{"-A FORWARD -j NWFF"}
	router.chains["mangle"]["PREROUTING"] = []string{"-A PREROUTING -i wgc1 -j MARK --set-xmark 0x1/0x1"}
	delete(router.chains["filter"], "MWG6FA")
	delete(router.chains["mangle"], "MWG6MA")

	if err := engine.Apply(ctx, hosts); err != nil {
		t.Fatalf("reconciliation after full native rebuild: %v", err)
	}
	if router.chains["filter"]["FORWARD"][0] != "-A FORWARD -j MWG6FA" {
		t.Fatalf("IPv6 guard not reattached first: %v", router.chains["filter"]["FORWARD"])
	}
	if router.chains["mangle"]["PREROUTING"][0] != "-A PREROUTING -j MWG6MA" {
		t.Fatalf("MAC mark not reattached first: %v", router.chains["mangle"]["PREROUTING"])
	}
	if len(router.chains["filter"]["MWG6FA"]) != 1 || len(router.chains["mangle"]["MWG6MA"]) != 1 {
		t.Fatalf("owned source-MAC chains not rebuilt: %v", router.chains)
	}
	if len(router.rules) != 1 || router.rules[12101] == "" {
		t.Fatalf("rebuild changed existing IPv6 policy priority: %v", router.rules)
	}
	if len(router.chains["filter"]["FORWARD"]) != 2 || len(router.chains["mangle"]["PREROUTING"]) != 2 {
		t.Fatal("native firewall entries lost after rebuild")
	}
}

func TestChangedNativeRuleOrderTriggersShadowRepair(t *testing.T) {
	router := newMockRouter()
	engine := DefaultEngine(router)
	ctx := context.Background()
	hosts := targetsFor(t, inventory.Host{
		IPv4: "192.0.2.43", MAC: "02:00:00:00:00:43", Interface: "wgc1",
	})
	if err := engine.Apply(ctx, hosts); err != nil {
		t.Fatal(err)
	}
	// Another native rule was inserted ahead of both MWG6 parent jumps.
	// This models one *possible* reason for the observed A→B after reconnect.
	router.chains["filter"]["FORWARD"] = append([]string{"-A FORWARD -j NATIVE_NEW"}, router.chains["filter"]["FORWARD"]...)
	router.chains["mangle"]["PREROUTING"] = append([]string{"-A PREROUTING -j NATIVE_NEW"}, router.chains["mangle"]["PREROUTING"]...)
	if err := engine.Apply(ctx, hosts); err != nil {
		t.Fatalf("shadow repair after reordered native rules: %v", err)
	}
	if router.chains["filter"]["FORWARD"][0] != "-A FORWARD -j MWG6FB" {
		t.Fatalf("expected safe filter shadow B: %v", router.chains["filter"]["FORWARD"])
	}
	if router.chains["mangle"]["PREROUTING"][0] != "-A PREROUTING -j MWG6MB" {
		t.Fatalf("expected safe mangle shadow B: %v", router.chains["mangle"]["PREROUTING"])
	}
	if len(router.chains["filter"]["FORWARD"]) != 4 || len(router.chains["mangle"]["PREROUTING"]) != 3 {
		t.Fatalf("wrong native rule counts after shadow switch: %v", router.chains)
	}
	if len(router.rules) != 1 {
		t.Fatalf("policy was duplicated: %v", router.rules)
	}
}

func TestPartialFirewallRebuildRefusesAmbiguousOwnership(t *testing.T) {
	router := newMockRouter()
	engine := DefaultEngine(router)
	ctx := context.Background()
	hosts := targetsFor(t, inventory.Host{
		IPv4: "192.0.2.43", MAC: "02:00:00:00:00:43", Interface: "wgc1",
	})
	if err := engine.Apply(ctx, hosts); err != nil {
		t.Fatal(err)
	}
	// If the native filter parent lost its MWG6 jump but the mangle parent
	// still has it, refuse a blind repair. This is a documented live gate.
	router.chains["filter"]["FORWARD"] = []string{"-A FORWARD -j NWFF"}
	if err := engine.Apply(ctx, hosts); err == nil {
		t.Fatal("split native firewall rebuild must be refused for manual inspection")
	}
	if len(router.rules) != 1 || router.chains["mangle"]["PREROUTING"][0] != "-A PREROUTING -j MWG6MA" {
		t.Fatal("unsafe partial recovery changed an existing mark/policy")
	}
}
