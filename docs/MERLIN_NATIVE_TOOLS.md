# Canonical Merlin native tool inventory

## Scope and provenance

Physical operator observation, 2026-11-29 BRT, ASUS RT-AX88U Pro, Asuswrt-Merlin 3006.102.9_0 (previously observed firmware), Linux 4.19.183 aarch64 (previously observed kernel). The new observation is the actual output of `/bin/busybox` from the operator's RDM export. It identifies **BusyBox v1.25.1 (2026-09-23 15:42:31 EDT)**, 157 distinct compiled applets. The build timestamp is the literal reported timezone, not the observation time. The latest export does not independently repeat firmware/kernel version reads. No raw terminal log, prompt, account or hostname retained.

This file is the canonical compatibility reference for drafting physical procedures on this firmware. Read it before writing shell commands. Refresh the inventory when firmware changes or relevant evidence contradicts it. Official source/configuration is supplementary, never a substitute for actual compiled capability.

## Exact applet inventory (157, in reported order)

```text
[, [[, add-shell, arp, arping, ash, awk, basename, bash, blkid, blockdev, cat,
chmod, chown, chpasswd, chroot, chrt, clear, cmp, cp, crond, crontab, cut, date,
dd, depmod, devmem, df, diff, dirname, dmesg, dnsdomainname, dos2unix, du, echo, egrep,
env, ether-wake, expr, false, fatattr, fdisk, fgrep, find, flock, free, fsck, fsck.minix,
fstrim, fsync, ftpget, ftpput, getopt, grep, gunzip, gzip, halt, hd, head, hexdump,
hostname, ifconfig, insmod, ionice, ipcrm, ipcs, kill, killall, klogd, less, ln, logger,
login, logread, ls, lsmod, lsof, lsusb, makemime, md5sum, mdev, mkdir, mkdosfs, mkfs.vfat,
mknod, mkswap, modprobe, more, mount, mv, nc, netstat, nice, nohup, nslookup, ntp,
ntpd, pidof, ping, ping6, poweroff, printf, ps, pscan, pwd, readlink, reboot, remove-shell,
renice, rm, rmdir, rmmod, route, sed, sendmail, setconsole, sh, sha256sum, sleep, sort,
split, strings, stty, swapoff, swapon, sync, syslogd, tail, tar, tee, telnet, test,
tftp, time, top, touch, tr, traceroute, traceroute6, true, tty, udhcpc, umount, uname,
uniq, unix2dos, unzip, uptime, usleep, vconfig, vi, watch, wc, which, xargs, zcat,
zcip
```

The native binary advertises `busybox --list`, `busybox [function [arguments]...]` and invocation via function name. The inventory proves inclusion, not every option, shell grammar feature, PATH symlink, permission, kernel feature, side effect or operational safety. It does not establish that a command absent from this list is absent as a separate executable. Do not invoke listed administrative/destructive applets merely because they exist.

## Confirmed capability and limitations

| Item | Evidence / use |
| --- | --- |
| `/bin/busybox` | Actual version and list returned successfully. Prefer explicit native path for applet inventory. |
| `which`, `type` | F0-B previously resolved sha256sum; type is shell-dependent, not an applet requirement. |
| `sha256sum` | F0-B resolved /usr/bin/sha256sum and native help; successful destination binary verification in multiple physical gates. |
| `ls`, `readlink` | Actual G5-P5 follow-up executed; both returned 1 for absent /proc/self/ns/net, not an unrecognized command. |
| `printf`, `cat`, `grep` | Present in native inventory; past physical procedures used basic forms. Do not extrapolate arbitrary flags. |
| `flock`, `bash`, `ash`, `fsync`, `cmp`, `diff`, `lsof`, `netstat`, `hexdump` | Listed, specific untested options/behavior remain unverified. |
| `command -v` | Operator reports unrecognized in actual shell; do not use in router procedures. command is a shell builtin on some shells, not inferred from applet list. |
| `stat` | Prior F0-B absence in tested native environment; not in applet list. |
| `unshare`, `timeout`, `tcpdump`, `ip`, `wg`, `iptables`, `ip6tables`, `opkg`, `ss`, `ipset`, `nsenter` | Not in this BusyBox applet list. Do not infer absence as separate executables. |
| `ip`, `wg`, `nvram`, `iptables`, `ip6tables`, `cru`, `ping`, `ping6` | Earlier F2 host-check found executable candidates; R3/G5 physical checks established specific ip/wg/firewall read behavior, not general grammar. ping/ping6 are also applets. |
| `tcpdump` | G5-P0 no executable at six checked native/Entware paths, not exhaustive. Candidate diagnostic package, not installed or verified now. |
| `/proc/self/ns/net` | Absent while /proc/self/ns exists in actual G5-P5 follow-up. Isolated namespace calibration retired on this device; installing userspace unshare cannot create missing kernel support. Exact kernel CONFIG_NET_NS not established. |
| AF_PACKET | Prior G5-P1 protocol-zero dormant socket verified; G5-P2 locked filter/readback/zero counters verified. Active positive packet reception and wire/continuity evidence still pending. |

## Native vs Entware decision policy

See [architecture](../ARCHITECTURE.md) and [standing agreement](WORKING_AGREEMENT.md). The operator reports Entware is already installed on permanently attached USB storage and now explicitly welcomes its use for development, diagnostics, independent validation and package installation when useful. This is not a blanket permission for assistant router access or arbitrary live installation; provide precise package/scope and operator executes. Prefer native and Go/kernel primitives when equally robust. Entware is not forbidden even for future runtime dependencies if a demonstrated technical advantage justifies the tradeoff; concrete dependency adoption is subject to explicit design review, safe lifecycle, compatibility, failure behavior and scoped operator approval. No package installed or dependency selected by this document.

For diagnostics, keep tools separate from Nexus runtime and its ownership/state; resolve exact paths and versions; avoid replacing native symlinks, global PATH shadowing, automatic service startup, uncontrolled upgrade or package changes affecting Diversion/amtm. A tool may aid observation but does not overcome kernel limitations. A future runtime dependency must be justified with evidence against native alternatives, explicit package/version/architecture/kernel compatibility and storage/boot availability, dependency health checks, predictable bounded execution, fail-closed behavior for safety-critical operations, graceful degradation only for noncritical optional features, reproducible tests and upgrade/rollback documentation. Never auto-install silently or route around missing protection. Existing static Go ARM64 core, provider independence and native Merlin ownership remain the baseline; no mandatory Entware runtime dependency introduced at this checkpoint.

## Related evidence

[F0 native tool checks](PHYSICAL_F0.md), [G5 physical gates](R4_TCP_CONTAINMENT.md), [current handoff](CHAT_HANDOFF.md).

## Entware inventory — pending operator evidence

Operator reconfirmed the revised native-first policy and asked to resume physical work by inventorying Entware's existing applications, packages and commands before installing only useful missing diagnostic tools. Particularly interested in tcpdump to avoid indirect diagnostics. Use the actual native BusyBox applet inventory above; do not repeat `command -v` mistakes. The proposed block explicitly uses `/bin/busybox ls` and conditionally calls the conventional `/opt/bin/opkg` path only if executable, reporting package listing and executable listing status independently. This is inventory only, not proof of all files being runnable, kernel support or package availability from feeds. The existence of `/opt/bin/opkg` and directories is to be verified, not assumed. No package index update, upgrade, installation, capture, service start, or policy mutation. Return RDM output; sanitize package/version and executable names/symlink targets as appropriate before committing (no private paths or raw logs). Then shortlist useful missing tools (tcpdump priority candidate), check feed/package dependencies and compatibility, and propose minimal scoped installation. Do not install unshare simply to overcome missing kernel namespace identity. No new runtime dependency or native admission.

```sh
(
  echo '=== ENTWARE: PATH ==='
  /bin/busybox ls -ld /opt
  echo '=== ENTWARE: OPKG ==='
  if [ -x /opt/bin/opkg ]; then
    /opt/bin/opkg --version
    /opt/bin/opkg list-installed
    printf 'packages_exit=%s\n' "$?"
  else
    echo 'opkg=/opt/bin/opkg unavailable'
  fi
  echo '=== ENTWARE: BIN / SBIN ==='
  /bin/busybox ls -l /opt/bin /opt/sbin
  printf 'executables_exit=%s\n' "$?"
  echo '=== ENTWARE INVENTORY END ==='
)
```

## Entware inventory — verified operator evidence (2026-11-29/30 BRT)

RDM export (2634 bytes) confirms /opt is a symlink to tmp/opt, /opt/bin/opkg executable; opkg version 80503d94e356476250adaf1f669ee955ec26de76 (2025-11-05). Package listing and bin/sbin listing both exit 0. 22 installed packages:

```text
column - 2.41.3-1
coreutils - 9.9-2
coreutils-base64 - 9.9-2
entware-opt - 227000-3
entware-release - 2025.05-1
entware-upgrade - 1.0-1
findutils - 4.10.0-1
grep - 3.12-1
libc - 2.27-12
libgcc - 8.4.0-12
libpcre2 - 10.47-1
libpthread - 2.27-12
librt - 2.27-12
libsmartcols - 2.41.3-1
libssp - 8.4.0-12
libstdcpp - 8.4.0-12
locales - 2.27-9
opkg - 2025.11.05~80503d94-1
terminfo - 6.4-3
zoneinfo-asia - 2025c-1
zoneinfo-core - 2025c-1
zoneinfo-europe - 2025c-1
```

Observed /opt/bin entries: ash -> /bin/ash; base64 -> /opt/libexec/base64-coreutils; column; diversion; egrep -> /opt/libexec/egrep-gnu; fgrep -> /opt/libexec/fgrep-gnu; find -> /opt/libexec/find-gnu; grep -> /opt/libexec/grep-gnu; locale.new; localedef.new; netstat -> /bin/netstat; opkg; sh -> /bin/sh; xargs -> /opt/libexec/xargs-gnu. /opt/sbin: ifconfig -> /sbin/ifconfig; route -> /sbin/route. No executable permission/behavior inference from name alone. No raw log or owner/host retained. Diversion observed as executable but not listed as opkg package; don't interfere with it. The coreutils package alone is not evidence that every GNU applet is installed. command is a shell builtin on some shells, not a missing package to install; keep using confirmed which or exact paths, no command -v here.

## Entware diagnostic shortlist and feed preflight

Public official catalog https://bin.entware.net/aarch64-k3.10/Packages.html checked: tcpdump 4.99.7-1, ss 4.4.0-11, conntrack 1.4.8-1, strace 6.18-2, coreutils-stat and coreutils-timeout 9.11-1. Actual configured feed/architecture, dependency versions and package compatibility still require physical metadata. These six are useful, absent in installed list and bin/sbin inventory; tcpdump priority for independent bounded capture; ss for socket metadata; conntrack for state inspection only; strace for scoped debugging only; stat for file metadata; timeout for bounded diagnostics. Defer ip-full because it introduces another ip implementation and needs explicit path resolution/override review. No unshare/kernel features inferred, no iptables replacement, no daemon or general upgrade. No package installed yet. Next operator action, scoped to updating package indexes (not installed packages) then displaying metadata and architecture and storage:

```sh
(
  /bin/busybox df -h /opt
  /opt/bin/opkg print-architecture
  /opt/bin/opkg update || exit 1
  /opt/bin/opkg info tcpdump ss conntrack strace coreutils-stat coreutils-timeout
  printf 'metadata_exit=%s\n' "$?"
)
```

No actual install, upgrade, packet capture, firewall or service mutation in this step. Index update writes Entware metadata and uses network; operator opts in by executing. If update fails, stop. Review actual dependencies/installed base before any installation. Do not dump opkg config credentials. No new mandatory runtime dependency. 

## Entware feed preflight — actual result and dependency simulation

Actual RDM upload (978 bytes) inspected directly. /opt storage: 3.6G total, 40.8M used, 3.4G available, 1% use. opkg architectures all 100 and aarch64-3.10 160. Official https://bin.entware.net/aarch64-k3.10/Packages.gz index update succeeded. Multi-argument `opkg info` returned only tcpdump, metadata_exit=0; do not infer other packages' metadata. Actual tcpdump 4.99.7-1, aarch64-3.10, not-installed, 455814 bytes package; depends libc, libssp, librt, libpthread, libpcap. Four base libs listed in previous installed inventory; libpcap not listed then. Check actual libpcap and other package dependencies individually; no repeat index update. Operator reports Diversion uninstalled to avoid interference, may reinstall after Nexus ready; this supersedes earlier installed assumption, not independently audited for remnants or DNS/policy state. Preserve other existing addons, do not remove/reinstall anything automatically; later verify coexistence. No package install in current evidence. Next use opkg documented --noaction test-only option (source https://lxr.openwrt.org/source/opkg-lede/src/opkg-cl.c; exact installed version support still to be observed) for combined diagnostic package plan; report output before real install, no force flags or upgrade. If option unsupported or simulation fails, stop, do not substitute actual installation. Individual metadata queries resolve previous multi-name omission. Exact proposed block:

```sh
(
  for pkg in tcpdump libpcap ss conntrack strace coreutils-stat coreutils-timeout; do
    echo "=== $pkg ==="
    /opt/bin/opkg info "$pkg" || exit 1
  done
  echo '=== INSTALL SIMULATION ==='
  /opt/bin/opkg --noaction install tcpdump ss conntrack strace coreutils-stat coreutils-timeout
  printf 'simulation_exit=%s\n' "$?"
)
```

No capture, native rule changes, new production dependency, router mutation by assistant or new CI. No raw terminal identifiers or storage mount name committed. Prior namespace gate remains retired.

## Entware diagnostic dependency simulation — PASS

Actual 5046-byte RDM export read from mounted attachment. Each of seven individual metadata requests returned expected aarch64-3.10 package and not-installed status. Combined `opkg --noaction install` completed simulation_exit=0. Simulation reports download operations, not proof that packages are installed. Exact planned additions (six utilities, eight libraries):

| Package | Version | Role |
| --- | --- | --- |
| tcpdump | 4.99.7-1 | diagnostic |
| ss | 4.4.0-11 | diagnostic |
| conntrack | 1.4.8-1 | diagnostic |
| strace | 6.18-2 | diagnostic |
| coreutils-stat | 9.11-1 | diagnostic |
| coreutils-timeout | 9.11-1 | diagnostic |
| libpcap | 1.10.7-1 | library |
| libnl-tiny | 2025.12.02~40493a65-1 | library |
| libnfnetlink | 1.0.2-1 | library |
| libmnl | 1.0.5-2 | library |
| libnetfilter-conntrack | 1.1.1-1 | library |
| libnetfilter-cttimeout | 1.0.0-2 | library |
| libnetfilter-cthelper | 1.0.0-2 | library |
| libnetfilter-queue | 1.0.5-4 | library |

All seven direct metadata entries depend on libc/libssp/librt/libpthread (timeout repeats librt). tcpdump also requires libpcap; ss requires libnl-tiny; conntrack requires libnetfilter-conntrack/cttimeout/cthelper/queue; stat and timeout require coreutils. Existing coreutils 9.9-2 satisfies metadata's unversioned dependency in this plan; no upgrade shown. No conflicts, removals or upgrades reported. Actual installation may still fail or differ; no force options, no blanket upgrade, no silent retries.

Next operator action is scoped installation of the six explicitly requested tools using existing indexes, with dependencies resolved by opkg, followed by installed inventory even if error, and package file listing on success (paths to be confirmed before version or diagnostic invocations). Operator opts in by executing. Do not initiate capture, ptrace, conntrack modification, service changes or replace native tools. Diagnostic packages only, not runtime dependencies of Nexus.

```sh
(
  echo '=== INSTALL DIAGNOSTIC TOOLS ==='
  /opt/bin/opkg install tcpdump ss conntrack strace coreutils-stat coreutils-timeout
  rc=$?
  printf 'install_exit=%s\n' "$rc"
  echo '=== INSTALLED PACKAGES ==='
  /opt/bin/opkg list-installed
  printf 'packages_exit=%s\n' "$?"
  [ "$rc" -eq 0 ] || exit "$rc"
  echo '=== DIAGNOSTIC PACKAGE FILES ==='
  for pkg in tcpdump ss conntrack strace coreutils-stat coreutils-timeout; do
    echo "=== $pkg ==="
    /opt/bin/opkg files "$pkg" || exit 1
  done
  echo '=== END ==='
)
```

If install fails, return output including partial inventory and stop. No automatic removal/rollback or retry. Compare actual packages/versions with plan, confirm actual executable paths and harmless version checks, then separately scope positive-capture/grammar evidence. Namespace calibration remains retired; no marked admission. No CI for this documentation-only checkpoint.

## Entware diagnostic installation — PASS

Actual RDM attachment RT-AX88U_Pro-5EE0(20261130-024549).local read directly. `install_exit=0`, `packages_exit=0`, all six package file queries completed through END. Post-install list contains 36 packages; original 22 package names and versions unchanged, plus all 14 planned additions at the exact versions in the preceding simulation table. No unexpected upgrade/removal reported. The six executable paths from actual opkg files output:

| Tool | Package version | Exact package-owned executable path |
| --- | --- | --- |
| tcpdump | 4.99.7-1 | /opt/bin/tcpdump |
| ss | 4.4.0-11 | /opt/sbin/ss |
| conntrack | 1.4.8-1 | /opt/sbin/conntrack |
| strace | 6.18-2 | /opt/bin/strace |
| stat | 9.11-1 | /opt/libexec/stat-coreutils |
| timeout | 9.11-1 | /opt/libexec/timeout-coreutils |

Do not assume aliases or symlinks for stat/timeout; use exact paths above. Package ownership does not yet prove execution or kernel feature support. Installation scope is complete; no further package changes needed. Next operator action: confirm executable version and two harmless utility smoke checks. No packet capture, connection enumeration, tracing, mutation, new packages, or service changes in this block. Individual status codes retained; version failures are evidence, not permission to retry or install automatically.

```sh
(
  echo '=== TCPDUMP ==='
  /opt/bin/tcpdump --version
  printf 'tcpdump_exit=%s\n' "$?"
  echo '=== SS ==='
  /opt/sbin/ss -V
  printf 'ss_exit=%s\n' "$?"
  echo '=== CONNTRACK ==='
  /opt/sbin/conntrack -V
  printf 'conntrack_exit=%s\n' "$?"
  echo '=== STRACE ==='
  /opt/bin/strace -V
  printf 'strace_exit=%s\n' "$?"
  echo '=== STAT ==='
  /opt/libexec/stat-coreutils --version
  printf 'stat_exit=%s\n' "$?"
  /opt/libexec/stat-coreutils -c '%F %a' /tmp
  printf 'stat_read_exit=%s\n' "$?"
  echo '=== TIMEOUT ==='
  /opt/libexec/timeout-coreutils --version
  printf 'timeout_exit=%s\n' "$?"
  /opt/libexec/timeout-coreutils 2 /bin/busybox true
  printf 'timeout_run_exit=%s\n' "$?"
)
```

After actual results, assess next G5 physical evidence and a minimal separately scoped positive capture calibration; do not infer packet visibility from tcpdump version. Existing namespace limitation remains; no native admission, production dependency or router access by assistant. No raw terminal log or host/user identity stored. Documentation-only checkpoint, no new CI.

## Entware executable validation — PASS
Actual 2128-character RDM export read directly. All eight recorded statuses zero: tcpdump_exit, ss_exit, conntrack_exit, strace_exit, stat_exit, stat_read_exit, timeout_exit, timeout_run_exit. tcpdump 4.99.7, libpcap 1.10.7 (64-bit time_t, compiled with TPACKET_V3), 64-bit executable. ss iproute2-ss4.4.0-11-entware; conntrack 1.4.8; strace 6.18 (no-m32-mpers); GNU stat and timeout 9.11. stat -c '%F %a' /tmp returned directory 777; timeout 2 /bin/busybox true exit0. Executable paths in preceding table verified. No active capture, socket enumeration, tracing, conntrack mutation or kernel TPACKET_V3 behavior established by version output. No new dependency adopted, no repeat verification. Operator reiterates use Entware as practical diagnostic resource whenever useful. Next separately scoped G5-P6 as documented in R4_TCP_CONTAINMENT.md. No raw log or shell identity committed.

## G5-P6 physical result — PARTIAL PASS
Actual RDM export read directly: capture_ready=1; ping_exit=124; outgoing exit0, 1 captured/1 received by filter/0 dropped; incoming exit124, 0 captured/0 received by filter/0 dropped. Both tcpdump instances listened on ppp0, LINUX_SLL (Linux cooked v1), snaplen64. Positive outgoing ICMPv6 matching observation; no reply observed within window; inbound capture remains inconclusive. No exact per-attempt ICMP ID correlation, no proof packet reached target or kernel/remote reason for timeout. Zero reported drops not proof of no loss elsewhere. Do not rerun same ICMP probe or treat timeout as tcpdump failure. Verified bounded timeouts in this scope. No raw packet, address of client, prompt or account data retained. G5-P5 remains retired, marked native admission closed. No new CI.

## G5-P6B — inconclusive TCP control
Actual operator RDM output: native curl 8.17.0 (arm-buildroot-linux-gnueabi), libcurl 8.17.0/OpenSSL 3.5.8, IPv6 feature, capture_ready=1. curl error 28 after 3092 ms (failed to connect to one.one.one.one:443); out_exit=124, in_exit=124; both ppp0 LINUX_SLL cooked v1, snaplen80, zero captured/received by filter/dropped. No evidence of matched outgoing SYN or incoming SYN-ACK. Does not establish absence of all TCP traffic, filter defect, server fault or ISP restriction. Fixed source port, bind, route, target and filter remain potential contributors. Native curl resolution gate succeeded; exact resolved path was not printed. No packet contents or private raw log committed. User explicitly requests comparative Google and Cloudflare targets, citing possible local routing differences in Brazil. No CI or code changes.

## G5-P6C — comparative WAN result and AiProtection hypothesis
Actual operator RDM inspected: Cloudflare and Google both ordinary and ppp0-bound route-get exit0; same RA gateway, ppp0 and global WAN source (redacted), metric1024. Both ICMP attempts exit124; curl28 after 3068/3087ms respectively, HTTP000, TCP/TLS time0. No matched positive WAN TCP evidence. Route lookup success is not connectivity. Prior fixed-port/capture filter removed; failure persists. Operator screenshot AiProtection master and all three modules ON; 152 historical malicious-site protection events, 0 Two-Way IPS, 0 infected-device prevention, 1 security assessment warning (cause unknown). Counts do not attribute these probes, do not infer no interference. ASUS documentation https://www.asus.com/br/support/faq/1008719/ describes inbound malicious packet and suspicious outbound detection plus event details; exact router-origin IPv6 hook behavior not established. Keep protections enabled while isolating source/routing. User-reported Diversion removal and prior policy unchanged. Similar community report https://www.snbforums.com/threads/router-cant-reach-ipv6-despite-clients-having-full-connectivity.95058/ (2025-06-26) described PPPoE router-origin failures with working clients and successful br0 IPv6 source ping on different model/firmware; hypothesis only, not evidence for this router. No raw WAN/LAN addresses or terminal identity in Git.

## G5-P6D — alternate router source result
Actual mounted RDM attachment read directly (3173 characters). ppp0 UP, global dynamic /64 address and link-local address, MTU1492; br0 UP, one global /64 address, different prefix, MTU1500. No private/public operator address values committed. Both source-specific route-get calls selected ppp0 via the same RA gateway but printed the WAN address as src despite supplied br0 from address. This is an observation of native route output, not proof of actual packet rewrite or failure of source binding. ping6 explicitly displayed br0 source and both attempts timed out with status124. curl status28 after 3057ms and 3094ms; HTTP000, time_connect/time_appconnect zero. No positive connectivity or packet evidence, source-only curl binding not independently confirmed on wire. Do not conclude that AiProtection, ISP or kernel is responsible. No repeat of identical router tests. Keep protections on; no changes to routes, firewall, VPN or packages. No CI/code changes.

## G5-P6J — paired interface observation result
Actual mounted RDM export RT-AX88U_Pro-5EE0(20261130-033049).local read directly. READY emitted. br0 EN10MB (Ethernet), ppp0 LINUX_SLL (Linux cooked v1), snaplen96. Both timeout124 as expected for capture count not reached; each 8 captured, 8 received by filter, 0 kernel drops reported. Cloudflare: one ICMPv6 echo request and three SYN observations of same TCP attempt including retransmissions; Google: same pattern. All eight LAN records have corresponding WAN records, same client global source, destination, ICMP id/seq or TCP source/destination port and initial sequence, length and displayed options. WAN timestamps follow LAN by 116–205 microseconds for these observations (not a latency benchmark). No matching incoming replies observed on either interface. Strong evidence of client forwarding to PPP capture point with no source rewrite for these packets, not proof of physical delivery, complete capture visibility, remote receipt, absence of errors from other addresses excluded by filter, or specific ISP defect. Zero reported kernel drops is not end-to-end loss measurement. Both captures ended normally via bounded timeout. No raw output, client addresses/ports, account or host identity committed. Positive ordinary forwarded IPv6 ICMP/TCP visibility on both capture points; not independent positive inbound control, native AF_PACKET active proof, WGC egress, or permission for marked pilot.

## Broadcom Flow Cache utility (research, not yet verified locally)
SNBForums developer documentation https://www.snbforums.com/threads/throughput-bandwidth-of-asuswrt-merlin-supported-routers.95723/ lists native fc status/enable/disable. Actual installed executable path, output and flag semantics pending G5-P6N. Not a BusyBox applet or Entware package. Read-only status first; no persistent NVRAM modifications. See R4_TCP_CONTAINMENT.md.

## G5-P6N — actual acceleration status
Operator RDM and saved System Information HTML read directly. Native /bin/fc status exit0; Flow Cache IPv6 learning Enabled, multicast IPv4/IPv6 Enabled, HW Acceleration Enabled, L2 & L3 mode, unicast learning Enabled max16383 active251, multicast learning Enabled max1152 active0. NVRAM fc_disable=0, runner_disable=0, qos_enable=1, qos_type=1; fc_disable_force and runner_disable_force returned empty (not zero). GUI confirms Runner Enabled and Flow Cache Enabled, BCM4912 B53 ARMv8 four cores 2000MHz, firmware3006.102.9 build Sep23 2026. This establishes current activation, not causal defect. No raw HTML/log or identifying information retained. Developer documents fc disable/enable in https://www.snbforums.com/threads/throughput-bandwidth-of-asuswrt-merlin-supported-routers.95723/ and older AX88U flow-cache workaround https://www.snbforums.com/threads/thread-1-386-1_alpha-build-s-testing-available-build-s.67101/page-13 ; older symptoms not identical.

Runtime disable/enable now physically exercised in G5-P6O: unicast/multicast learning toggled successfully, IPv6 Learning and HW Acceleration remained Enabled, active unicast 145 OFF / 5 restored. Two HTTPS IPv6 controls failed during OFF. GUI post-restore not independently observed. No persistent flags changed by the reported commands; not evidence of full hardware bypass. See R4_TCP_CONTAINMENT.md.


## G5-P6P — inbound peer visibility validated
Native ping6 -I ppp0 -c 3 to actual link-local gateway succeeded 3/3; Entware tcpdump matched 6 ICMPv6 records at both ppp0/eth0, zero reported drops. Native traceroute6 inventoried but actual flags/hop limit semantics not yet verified; see G5-P6Q. Avoid assuming ping6 -t controls IPv6 hop limit (upstream 2025 patch). Severino is Entware, not its tcpdump executable.


## G5-P6Q — native traceroute6 validated
Actual BusyBox help confirms -n -m -q -w -i -s; default UDP base port33434. ppp0-bound one-hop probes to both references observed with global WAN source and actual hlim1; matched destination ICMPv6 Time Exceeded and trace output. See R4_TCP_CONTAINMENT.md. No need for Entware traceroute or ping6 TTL workaround for this control.
