# Migration / rollback (design only; no commands for automatic execution)

Operator approved uninstall of AVP-vNext and MWG6. Before physical work capture external NVRAM/JFFS/USB backups, releases, manifests, hook blocks, crons, IPv4/IPv6 rules and native DNS/kill-switch baseline. AVP was paused historically; rediscover, never assume stale paths/IPs. Use original verified binary/maintenance kit for scoped removal, not blanket rm or flush. Disable both controllers, confirm no writer, remove only owned kernel objects and hooks, verify native rules and Diversion/amtm unchanged. Removing MWG6 can expose native IPv6 until Nexus ready; operator accepted availability-first but must know exposure. Keep recovery bundles off-router; do not remove known-good MWG6 until rollback and fallback plan ready. New controller refuses old active hooks/cron/ownership. Read-only first and single host before automatic start. Native kill switch unchanged unless demonstrated necessary; verify intentional WAN and recovery. Rollback restores last verified native/MWG6 configuration from backup and known-good releases, not unverified stale state.


## 2026-11-28 — F3-B reviewed; operator authorizes early legacy removal; M0 prepared
F3-B actual output: exit=2, 14 issues: one private/unknown issue, one legacy cron, two legacy firewall findings (ip6tables/filter and mangle), five potential mark conflicts --set-xmark 0x10000/0xf0000, five legacy hooks (firewall-start, wgclient-start, wgclient-stop, service-event-end, services-start). No attribution of the unknown issue or exact ownership from count alone. Operator explicitly requests removing AVP-vNext and MWG6 now, before Nexus activation; supersedes eventual-only timing. Native ISP IPv6 may resume for selected clients during the gap; no promise of leak protection or imminent production readiness. Preserve native Merlin, VPN Director, WGC/DNS/kill switch, amtm/Diversion/Entware and reference repos. Read actual legacy source: Allukardh/AVP-vNext cmd/avpctl/main.go implements lifecycle remove then restore-base (exact recorded owned rules under lock); Allukardh/Merlin-WireGuard-IPv6 tools/maintenance/uninstall.sh requires preflight exact five hooks and readable status, lifecycle disable --apply, remove --apply, lifecycle remove --apply, postchecks before purge. Script uses command -v unavailable in current shell, so plan direct original installed binaries only after M0 review; no blind run/purge. Backup externally first (NVRAM/JFFS/USB as applicable, legacy releases, hooks, native baseline; private, never upload); verify actual installed versions/status and no active writer. M0 read-only inventory and backup are next; removal/purge separate dependent steps with operator executing, no repeated approval for already authorized legacy retirement, but do not bypass safety or infer Nexus production approval. No router mutation in this turn; no code/CI change. F4 deferred until post-retirement F3 rerun and remaining issue investigation. Existing verified preview unchanged.

### M0 — read-only inventory and backup before legacy removal
Use existing LAN IPv4 SSH. Preserve off-router private backups of router settings and JFFS (including both addon roots and shared hook scripts), USB/Entware if not already backed up, native rule/DNS/kill-switch baseline; keep known-good release bundles. Do not send private backups or raw rule lists. Run:
```sh
(
    a=/jffs/addons/avp/current/avpctl
    m=/jffs/addons/merlin-wg-ipv6/current/mwg6
    echo '=== Merlin Nexus M0 ==='
    for b in "$a" "$m"; do
        if [ -x "$b" ]; then
            "$b" version
            printf 'version_exit=%s\n' "$?"
            "$b" lifecycle status
            printf 'lifecycle_exit=%s\n' "$?"
        else
            printf 'missing executable: %s\n' "$b"
        fi
    done
    if [ -x "$m" ]; then
        "$m" status >/dev/null 2>&1
        printf 'mwg6_status_exit=%s\n' "$?"
    fi
    if [ -x "$a" ]; then
        "$a" status
        printf 'avp_release_exit=%s\n' "$?"
    fi
    echo '=== M0 complete ==='
)
```
Review status before any mutation. If any status output contains private network details, redact those before sharing. Confirm backup and native IPv6 exposure during gap acceptable; if protected devices still require VPN IPv6, pause removal until an acceptable interim policy is selected. Do not run doctor from AVP (active probes). Do not execute purge or edit shared scripts manually.
