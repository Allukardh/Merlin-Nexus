# Offline preview

The first CLI accepts supplied JSON observations, not live measurements. Run go run ./cmd/nexus version; go run ./cmd/nexus profile list; go run ./cmd/nexus profile show balanced; go run ./cmd/nexus plan --input testdata/example-plan.json. A custom profile is a complete AdaptiveProfile JSON file (export a built-in, edit and pass --profile-file). Numeric parameters are provisional and must be calibrated. Both families must be explicitly up, and VPN handshake age must be known; score uses the worse family, baseline latency + 2*jitter + stale handshake penalty plus graduated packet loss. Unknown health is not confirmed outage. Confirmed current outage bypasses cooldown to a verified replacement; WAN may be selected when no verified VPN remains. Healthy WAN returns to a stable healthy VPN within tolerance, preventing the old requirement that VPN outperform WAN. Preference is per device. Improvement must persist across consecutive evaluations, distinct from cooldown. The sample is synthetic. No actual kernel routes, checksums, release installation, hooks or legacy removal are commanded by this CLI. Source reconcilers are reference adapters, not linked to the CLI. Next work: one atomic discovery snapshot, timestamped live dual-family probes, exact ownership and transactional adapter integration with failure injection; then lifecycle/release and physical gates. Never deploy the preview as a router controller.


## Saved partial-removal evidence review

The offline preview also supports:

```sh
nexus partial-review --input evidence.json --fingerprint SHA256
nexus partial-review --input - --fingerprint SHA256 < evidence.json
```

Replace SHA256 with the exact 64 lowercase hexadecimal fingerprint produced alongside the canonical evidence by the internal inspector. Input is the **evidence object itself**, not the outer observation envelope, a journal, or a confirmation. Both options are required exactly once, in either order. Compact and indented canonical JSON are accepted. The hash is of the canonical compact evidence, not necessarily the byte-for-byte file. No evidence is automatically obtained or exported by this CLI.

A named file must be a private regular file (no group/other permissions; typically 0600), not a final-component symlink, FIFO, directory, or device. The reader is bounded at 8 MiB, checks file identity/size/mtime across the read, and never writes the input. Stdin is equally byte-bounded but can wait for EOF and cannot establish the source file's permissions. Keep full evidence private and local; never add real evidence to Git, upload it publicly, or copy it into support logs. This does not implement a secure export facility or protect arbitrary parent-directory paths.

Output is a fixed-field advisory JSON summary limited to 2048 bytes, including the chosen operation/consequence, phase, mode, committed side, fingerprint, evidence size, and recorded route proof counts. It does not emit raw IP/MAC addresses, target addresses, commands, input paths, boot IDs or parser errors. Invalid arguments, unsafe input, invalid evidence or hash mismatch fail without a summary. Generic errors deliberately omit private details. Output failures return an error; a failing output stream may have accepted a partial summary.

`recorded_evidence_only` and `fresh_proof_required` are true; `apply_enabled` is false. A retained-only proof is not a full-scope proof; zero removed devices proved does not establish that no devices are affected. The hash is not authentication or a signature. The command performs no kernel reads, live probes, lock admission, journal/state reads or writes, confirmation generation, worker acknowledgement or operation execution. No partial-apply/execute/recovery CLI is exposed. This remains an offline preview, not production authorization.
