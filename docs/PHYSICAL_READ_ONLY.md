# Physical read-only validation protocol — proposed, not authorized

Target: ASUS RT-AX88U Pro, Asuswrt-Merlin, existing network and legacy addons unchanged. This protocol is groundwork for a future explicitly approved physical diagnostic session, not an instruction to execute now. Green CI only proves simulated behavior and preview compilation.

## Admission before any physical activity

- Confirm the exact tested code SHA and CI artifact ID, archive digest and binary checksum from that artifact; do not use a pending build.
- Verify the operator's current router model/firmware, legacy controller status, available scratch space and maintenance constraints. Do not infer that old chat reports describe the current device.
- Obtain explicit approval for the limited physical scope and for any transfer of a preview binary. No installation, persistent copy to JFFS, cron/hook registration, controller start, legacy disable/removal, route/firewall/NVRAM writes or service restart.
- A later approved transfer may use an operator-selected isolated RAM scratch directory, not an existing Nexus state or journal path. Copying/chmod of a preview binary is a filesystem change, not a purely passive read; it must be separately within the approved scope. Verify checksum before execution. Avoid running any other executable from the artifact.
- Do not perform a filesystem write-semantics trial as part of the read-only session. Do not alter the network to make a diagnostic pass.

## Planned diagnostic order

| Stage | Observation | Evidence/limit |
| --- | --- | --- |
| Identity | nexus version | offline-preview, exact commit |
| Passive metadata | nexus host-check | architecture, CPU count, fixed native executable candidates, proc descriptor directory, filesystem type/read-only metadata for proc/runtime/persistent roles |
| Native discovery and audit | nexus doctor-summary | aggregate selected devices/tunnels, both WAN coverage flags, committed/journal status, legacy/collision issues count, route simulation status |
| Private detail only if needed | nexus doctor | full private diagnostic; keep local and redact before sharing |
| Repeat approved diagnostic | host-check and doctor-summary | record individual elapsed time, CPU and peak RSS; compare under similar load and note conditions |

Host-check performs no native commands or writes. Doctor-summary uses the existing bounded doctor inspection (30-second cooperative context), including native table inspection and route lookup simulations if committed state exists; no ping/rank or worker. Native firmware read commands may have incidental kernel effects (e.g. route lookup cache); no claim of zero kernel activity. Nonzero exit is useful blocked/incomplete evidence, not a reason to repair. Presence of MWG6/AVP references is a blocker for future coexistence, not permission to remove them. Raw doctor output may contain LAN addresses/rules/boot IDs, hook references or other private context; never publish unredacted output or NVRAM dumps. Summaries omit raw identities but still reveal coarse network/device counts and platform metadata.

## Measurement interpretation

Each diagnostic reports elapsed microseconds measured inside the command before output; CPU microseconds and peak RSS KiB for the process lifetime, plus waited-for child-process rusage. Linux children peak RSS is the largest waited child, not sum or concurrent total. Do not interpret elapsed/CPU as cycle latency or peak RSS as aggregate resident memory. Excludes launch overhead, final serialization and transport. A successful syscall reports observation, not performance acceptance. No production latency, CPU budget, memory budget or packet delivery is established by this diagnostic. Keep samples separate rather than reporting only best case. Compare physical measurement against workload and later controlled functional/canary budgets; no invented thresholds.

## Filesystem capability boundary

Metadata alone does not prove private export durability, hard-link publication, procfs descriptor anchoring, fsync semantics, mount persistence, capacity, or power-loss behavior. Host-check does not create anything. A separately approved isolated scratch-file test would be needed for actual write/link/fsync/remove checks, using a filesystem representative of the intended deployment and exact owned objects, never runtime/journal/native config paths. It would not prove power-loss durability or authorize production. Record failures; no fallback to unsafe overwrite or cleanup of unknown objects.

## Exit and stop criteria

Stop on unexpected target/commit, unsupported architecture, timeout, missing required metadata, inconsistent audit, any unplanned mutation or operator concern. Keep the existing network and legacy system untouched. No automatic retry loop, recovery, migration or apply. Retain only sanitized summary and exact artifact/command exit status; any local cleanup of an approved scratch transfer requires its own scoped permission. The next engineering step is to interpret real observations before proposing a further gate. Physical acceptance and production remain closed.
