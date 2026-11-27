# Drift diagnosis after native rebuild

doctor classifies missing expected rules and absent/detached chains separately from foreign rules, unreadable state, partial or reordered chains and unregistered NX names. Missing-only is an observation, not permission to repair. Actual repair still requires boot/state/intent, no pending journal, native policy checks, guarded reconstruction and final verification. Fixture tests simulate native removal and conflicting rule/chain insertion, with no diagnostic writes. Real Merlin timing remains untested.
Internal missing-only repair is now implemented in control.Repair and repair.Gate (see DRIFT_REPAIR.md). It preserves committed state and no-ops intact policy. Earlier interrupted repair still requires explicit verified recovery; no production CLI.
