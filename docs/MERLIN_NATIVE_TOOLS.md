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
