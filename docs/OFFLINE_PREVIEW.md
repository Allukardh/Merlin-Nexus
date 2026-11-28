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


## Private export of an already collected observation (internal only)

`cycle.ExportManualPartialEvidence(directory, name, observation)` is a separate local-file transport helper. It accepts already collected evidence and its exact canonical fingerprint, repeats offline review, and publishes the canonical JSON evidence object (without a wrapping envelope or extra newline) consumable by `partial-review`. It accepts no firmware, state, journal, worker or execution adapter. No CLI command invokes it yet.

The directory must exist, have an absolute clean path, be owned by the effective UID, have mode 0700 and not be a final-component symlink. The name is a simple ASCII filename ending in .json, without path separators. The caller must choose a trusted parent path. The Linux implementation anchors file operations to the opened directory descriptor through /proc/self/fd; procfs, hard-link support and directory fsync must be available. These requirements remain unverified on the physical router. It does not protect against privileged or same-UID interference.

The helper creates a private temporary file with mode 0600, writes bounded canonical bytes, syncs and closes it, atomically links it to the requested filename without replacing any existing destination, removes the temporary name, and syncs the directory. A successful result records fingerprint, byte count, published and durable flags; apply_enabled remains false. Any failure after linking reports published=true but durable=false; do not blindly retry or delete the existing file. Inspect the destination privately and verify its fingerprint. An abrupt process/system interruption may leave private temporary files; no automatic cleanup/adoption of unknown files is performed. Durability is subject to the filesystem and device honoring fsync.

Export is not authentication, authorization, current proof, encryption or backup. Full evidence contains private device and policy data; keep it local and out of Git and logs. No live capture, export command, operator execution, or worker activation is enabled.


## Offline operator options and explicit confirmation preparation

```sh
nexus partial-options --input evidence.json --fingerprint SHA256

nexus partial-prepare-confirmation --input evidence.json --fingerprint SHA256 \
  --operation resume_partial_forward \
  --ack-fresh-proof-required --ack-native-selection-unchanged
```

Use the actual evidence fingerprint and operation; the example operation is not a default. Both commands accept private regular files or bounded stdin, exactly as partial-review. They do not capture observations. The options view derives structural inspection candidates from the lifecycle embedded in an already collected selected proof; the selected proof boundary is shown separately. An alternative option is not proof of its routes or permission to execute it. It needs its own new specialist inspection. There is no standalone lifecycle capture/input command yet.

Preparation requires all three value options and both acknowledgement flags exactly once. The operation must be one of start_partial_forward, resume_partial_forward, start_partial_reverse, resume_partial_reverse and must match the selected proof, not merely a listed structural alternative. The two acknowledgements explicitly accept the need for fresh proof under the writer lock and that native selection will not be reverted. There is no automatic choice, default acknowledgement, apply flag or fallback.

Output is a bounded advisory JSON object (maximum 2048 bytes), containing the confirmation object, selected consequence and recorded proof boundary, plus recorded_evidence_only=true, fresh_proof_required=true and apply_enabled=false. The nested confirmation is data for a future internal caller; the document is not an execution token, authorization or authenticated signature. No CLI accepts it for execution. A future executor must receive the full exact evidence and confirmation and repeat proof under its lock. Neither command writes files, reads the kernel, acquires the controller lock, acknowledges events or executes operations. Output errors are sanitized; a failing stream may accept only a partial summary. No live capture, export, apply or worker command is enabled.
