# Next physical gate — positive forwarded VPN control (proposed, not authorized)

## Verified candidate and provenance

Exact technical SHA a2c247064bcb97037e722641daa42751b450ab06, tree 96720e27a75463d10e5ab46db06389b786835253, CI 46552768682 SUCCESS 12/12, verify job 142322367486. Artifact 15441054834, uploaded ZIP SHA256 a6714a6b0bdf3e4acb9a184e06da4e9eb58baa24ef4affdeaa0785aaffb5650f, 1471319 bytes, nonexpired. Exact verify log reports static ARM64 binary SHA256 19d68e672ecff225b3584a49ed43ef36d5915873b40c769e5d3a464c1d25ec30, 3604632 bytes and matching vcs.revision. Archive not independently downloaded. This candidate is not admitted to native operation. The next diagnostic below does not need a new binary transfer.

## Reuse of actual historical observations

Reviewed the exact technical acceptance matrix and historical main docs at 057349db9a53419ea76d2fd354f8945a445ad751, notably MERLIN_NATIVE_TOOLS.md, R4_TCP_CONTAINMENT.md, PHYSICAL_READ_ONLY.md, R4_IPV6_EVIDENCE.md and CHAT_HANDOFF.md. These are retained records of previously inspected operator results, not new observation of the router.

| Existing gate | Reusable result | Not established |
| --- | --- | --- |
| F0–F4, M3–M5 | Native tooling, private RAM transfer, passive baseline, legacy retirement at their historical scope | Present boot/configuration identity or current private state-store durability |
| R3 | 12 router-origin IPv6 cells; all 10 WGC connections succeeded, both WAN TCP attempts timed out | Actual forwarded client success, independent marked wire egress |
| G5-P0/P1/P2 | Native firewall listings, dormant AF_PACKET and locked filter/statistics calibration on ppp0/wgc1 | Active native observer reception, coverage under acceleration |
| G5-P5 | Namespace identity unavailable on this firmware | Do not repeat namespace attempt or bypass into root namespace |
| Entware | tcpdump 4.99.7/libpcap 1.10.7 and bounded timeout executable verified; positive native capture controls already performed | No mandatory runtime dependency; no need to install more packages |
| G5-P6J/M | Eight paired br0/ppp0 outgoing client IPv6 records; separate lower eth0 outgoing evidence | Global replies or proof of all packet visibility |
| G5-P6P/Q | Matched positive peer replies on ppp0/eth0; global WAN-source first-hop ICMP errors | End-to-end IPv6 forwarding or successful forwarded VPN traffic |
| G5-P6O/R | Runtime Flow Cache learning OFF did not restore IPv6; matching external trace boundary from ASUS and direct Windows client | Exact ISP root cause; full hardware bypass not established |

The original WAN investigation is closed at its practical evidence boundary. Native WAN IPv6 end-to-end acceptance remains deferred by operator decision. No repeat of provider traces, AiProtection toggles, Flow Cache changes, reboot, WAN reconnect, or marked pilot experiments. Do not mistake native IPv6 timeout for Nexus containment.

## Smallest new observation

Use Entware as an independent diagnostic tool, not a new Nexus runtime dependency. One already VPN-routed, operator-controlled LAN client capable of ordinary bounded curl requests (prefer Windows laptop if already selected through Merlin VPN Director), and its actual healthy WGC interface. No VPN Director edit, tunnel change, local VPN, proxy or new package for this gate. If no suitable client is already selected, stop and plan a separate explicit isolated-client scope; do not change policy implicitly.

Before capture, recheck current router identity/firmware and that selected client is actually assigned to the named WGC using existing read-only native inventory; check that br0 and actual WGC interface exist and that expected IPv4/IPv6 route lookups succeed. Do not print private raw inventory. Record current acceleration status with /bin/fc status, no toggle. Previous exact tools /opt/bin/tcpdump and /opt/libexec/timeout-coreutils remain the expected paths; fail closed if missing. Do not use command -v. Current client identity and actual WGC must be supplied/confirmed by operator; no assumptions that wgc1 or any remembered client is currently selected.

One synchronized positive-control window: narrow nonpromiscuous bounded capture on br0 and actual selected WGC only, limited to explicit test TCP/443 endpoints/controlled client attempt(s), no payload display, pcap, background service or full-interface dump. Use existing P6J readiness/timeout pattern with two interfaces, short finite window, small packet cap, private temporary logs, exact cleanup of own files only. Operator runs one IPv4 and one IPv6 ordinary HTTPS request to a previously tested fixed endpoint (Cloudflare 1.1.1.1 / 2606:4700:4700::1111), explicit DNS resolution, family and no proxy. Use a dedicated local source port per request if supported and unoccupied to constrain observation; if NAT rewrites tuple or capture cannot correlate, report inconclusive rather than widening collection or interpreting absence. Exact command block can be instantiated after the actual current client/tunnel is confirmed and capture scope approved; do not run the historical WAN script as substitute.

Positive result requires successful client transport, corresponding outgoing and inbound records on both capture points, independently correlated endpoint/family/tuple or justified translation/sequence/timing, clean bounded accounting and stable pre/post identity/policy. A single successful request is only a positive visibility control for those packets under current acceleration state. It does not establish complete observation, all protocols/flows, physical wire delivery, or no leak. Failure/incomplete capture is evidence, not authority to disable acceleration or alter routing. No WAN6 tests required in this gate, no native Nexus guards, no native AF_PACKET active pilot, no production admission.

After this one observation, decide whether existing positive controls suffice for a later narrow containment test design. Native guard currently denies affected traffic; it cannot certify positive forwarding while attached. A controlled independently protected canary with explicit ownership/rollback and bounded failure behavior still needs design and authorization. Do not collect more evidence merely to keep progressing. No action by assistant on ASUS. No CI for docs-only checkpoint.
