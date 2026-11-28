# START HERE — Merlin Nexus continuity

This is the canonical entry point for a fresh ChatGPT conversation or engineering agent. Repository: Allukardh/Merlin-Nexus, main. Project formerly AVP-vNext; Nexus is the independent successor to AVP and MWG6. No chat export, addon, transcript, or saved conversational memory is needed for engineering continuity.

## Read in this order
1. AGENTS.md and docs/WORKING_AGREEMENT.md — standing operator instructions, permission and rhythm.
2. docs/CHAT_HANDOFF.md — exact current task, code refs, CI and next atomic action.
3. STATUS.md (especially latest section), docs/CONTINUITY_LOG.md (decisions and causal history), ROADMAP.md, ARCHITECTURE.md, README.md.
4. Relevant subsystem notes (currently docs/PHYSICAL_READ_ONLY.md and docs/PHYSICAL_F0.md) and actual code/tests. docs/PROJECT_CONTINUITY_STANDARD.md governs checkpoints.
5. Verify actual main HEAD, CI conclusions for exact code SHAs, and artifact presence/digest; reconcile any changes since the checkpoint before modifying code.

## Resume, not restart
The operator's "continue", "pd continuar" or equivalent means perform the next safe offline engineering batch now. No need to ask what to do, repeat the prior design process, ask for a chat export, or re-request existing authorization. Work autonomously at the maximum safe pace, expand related test/implementation batches, preserve coherent commits and evidence. If a CI is pending, do not claim success; use independent safe work where possible and check before promotion. Use the live repository as source of truth; this document is not a fixed cursor.

## Current frontier — F3 discovery PASS; native audit blocked (2026-11-28 BRT)
F0–F2 complete; F3 executed, exit 2 with 14 issues and discovery complete. Next F3-B scoped read-only issue classification, see latest docs/PHYSICAL_READ_ONLY.md and handoff. No full raw output, no repair, no changes to MWG6, no F4 until findings reviewed. Existing verified candidate unchanged; no repeat transfer/hash.

## Simple prompt for a fresh chat
Continue Merlin Nexus from Allukardh/Merlin-Nexus (main). Read START_HERE.md and follow its instructions; preserve our established pace and autonomy. Resume the first incomplete gate in the latest cursor; do not repeat completed observations or approvals. Continue safe independent work as appropriate.

If GitHub is not connected or access fails, say so and request access to this repo or the minimal handoff files. Never invent a commit, CI result or router measurement.

## Latest resume cursor — F3-B prepared; audit findings pending
## 2026-11-28 — F3 executed; discovery PASS, native audit BLOCKED; F3-B prepared
Operator supplied actual doctor-summary log, schema 1, discovery_complete=true, native_audit_ready=false, selected_devices=2, tunnel_count=5, WAN4/WAN6 coverage true, state/journal absent, drift/forwarding not_observed, issue_count=14, checks_passed=false, packet_delivery_verified=false, apply_enabled=false, exit=2. Physical usage elapsed_us=130612, self user_cpu_us=17032 system_cpu_us=9171 peak_rss_kib=4540, waited children user_cpu_us=20085 system_cpu_us=81152 peak_rss_kib=4540, observed=true, cumulative_cpu_and_peak_rss=true. Total cumulative CPU 127440 us (self 26203, children 101237); process/child peaks not summed; elapsed internal only, one blocked audit sample, not production timing or packet proof. Exact candidate unchanged. Source internal/doctor/doctor.go and internal/preflight/audit.go reviewed at f6837fc: top-level issues aggregate native audit and known legacy hooks, possible other issues. Cannot attribute the 14 to MWG6 or native incompatibility from summary alone. F3-B proposed separate read-only doctor invocation, same binary, console filter emits top-level issue categories, fixed legacy hook/table names and numeric mark operation operands only; raw detail not shared, no file written, no repair or legacy change. Unknown issues redacted for subsequent targeted review. F4 postponed until audit findings interpreted. Operator assent by execution. No new code/CI or active probes. Production closed.

### F3-B command (prepared, not performed)
```sh
(
    /tmp/nexus-f1-f6837fc/nexus doctor
    printf 'doctor_exit=%s\n' "$?"
) | awk '
    /^  "issues": \[/ {inside=1; next}
    inside && /^  \]/ {inside=0; next}
    inside {
        n++
        if (/potential native mark conflict:/) {
            printf "issue_%d: potential native mark conflict", n
            for(i=1;i<NF;i++) {
                if ($i ~ /^--(set-mark|set-xmark|or-mark|xor-mark|and-mark|nfmask|ctmask|mask)$/) {
                    v=$(i+1)
                    sub(/",?$/, "", v)
                    if(v ~ /^(0[xX][0-9a-fA-F]+|[0-9]+)(\/(0[xX][0-9a-fA-F]+|[0-9]+))?$/)
                        printf " %s %s", $i, v
                }
                if ($i ~ /^--(restore-mark|save-mark)$/)
                    printf " %s", $i
            }
            printf "\n"
        } else if (/^    "(legacy cron remains|legacy (hook reference|firewall objects remain): [A-Za-z0-9_\/-]+|hook inspection failed: [A-Za-z0-9_-]+|firewall inspection unavailable: [A-Za-z0-9_\/-]+|cron inspection unavailable|no connected IPv[46] LAN prefix|managed host outside verified LAN|incomplete discovery)"[,]?$/) {
            print "issue_" n ": " $0
        } else {
            print "issue_" n ": other (private detail omitted)"
        }
    }
    /^doctor_exit=[0-9]+$/ {
        print "issues_seen=" n+0
        print
    }
'
```
