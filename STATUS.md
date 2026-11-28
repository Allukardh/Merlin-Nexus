# Status — 2026-11-26 evening

**Phase 2 integrated backend simulated PASS; production gate CLOSED.** Nexus 0.1.0-dev remains a preview. No installation, physical tests, old addon removal or kill-switch changes. MWG6 considered complete and DNS resolved per operator; preserve current production setup until migration. AVP-vNext historically paused. Original refs and succession notices in docs/PROVENANCE.md and CHAT_HANDOFF.md.

## Verified code and CI
All six prior-session code workflows completed SUCCESS: 45863570269, 45863846102, 45864022609, 45864263053, 45864474341, 45864601835 (last prior code 483924c544c59fd67a79361487c55006b711f397).
- 01f40f8476f93fe58ee1b472d15efa5d186d1ab8 / 45921317690 PASS: strict dual-family rule ledger, deterministic IPv4 allocation, exact selectors, guarded reconciliation and known-subset recovery.
- 6095ca1821fd88c2235b890b54415ceee8b5fb02 / 45921381984 PASS: flock and private volatile write-ahead journal, pending/corrupt/crash refusal.
- 81bc413afd18e6b8e0ea229c2802208ac5b4ed79 / 45921476005 PASS: staged IPv4/IPv6 firewall specs and affected-MAC-only temporary guards; local prefix exemptions.
- 1de4f3828ae31e3f0a97266a97ed2710155b3bda / 45921572552 PASS: exact detached chain driver, attach/detach, no flush, foreign refusal and partial stage cleanup.
- bd6a890b1b0c0128593e496e297d61253cc03cbe / 45921667319 PASS: bind rule/chain adapters and journal in one backend with injected observer.
- a3d88afaa042beee8381ef60d249d491c8630cda / 45921740433 PASS: simulated first activation, VPN→WAN, IPv6 add and state write failure rollback, WAN→VPN, foreign chain refusal. Fake rule runner requires both guards; chain driver/observer simulated. All vet/unit/race/preview build steps pass. ARM64 preview artifact 15165075391.
- 9ddacf6e790b62aea152585d8129aefce31d43db / 45921843853: forwarded route simulation by IPv4 source and observed IPv6 GUA/MAC with expected mark. CI PASS.

## Additional runtime and cycle integration — 2026-11-26
- f75d784aab92e2d324871f31ea8c6b25ef757b57 / [45922364030](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45922364030) — SUCCESS: boot-bound atomic committed state.
- cd8c4b5f687830df9772275afdc7ff0310133507 / [45922427032](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45922427032) — SUCCESS: native collision audit, connected LAN scope.
- 05cf4003b797a6e7862a12c3b246b470e0321978 / [45922480567](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45922480567) — SUCCESS: freshness, replay refusal and route revalidation.
- b806d3f73f612f7815c8ac96f06039dbea21ed38 / [45922525873](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45922525873) — SUCCESS: read-only doctor and strict preview command grammar.
- 1fc0d3a9df54f3207f0dc03429003328bc9385ed / [45922593019](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45922593019) — SUCCESS: strict observer with boot/intent/route/freshness and persistence contract.
- f6e490f7dca4ef84a09b432f4fc0b3e32fd43f60 / [45922669729](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45922669729) — SUCCESS: pure adaptive cycle planner, bootstrap, state-only and switch.
- a8f51f80c4f834aa230a3adbcf640b718579ef29 / [45922720155](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45922720155) — SUCCESS: state-only locked executor, revalidate before counter persistence.

## Client isolation, structural failover and recovery evidence — 2026-11-26
- 691fd8c05bc520745cacc8604483e21b29d1aa1d / [45924021261](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45924021261) — SUCCESS: per-device unobserved neighbor isolation and structural WG absence.
- 9e281711defad882b9016335d0abcfd349792468 / [45924069043](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45924069043) — SUCCESS: scoped observer and prior unavailable-path exception.
- cdbfdb04aad7404e727864e134a7f757d502c4c3 / [45924161467](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45924161467) — FAILURE: first combined command-adapter fixture; failure from simulated IPv6 token count.
- 832646b96c43b714e47e043872eca94352005dd6 / [45924186422](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45924186422) — SUCCESS: corrected fixture, full bootstrap / isolated failover / rollback / retry.
- 8be016574d5180a982a10a032507fe47e864cfe0 / [45924239091](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45924239091) — SUCCESS: independent kernel-link corroboration of structural absence.
- 4f7897d0a50d2ba4161e133f3f75cfcbddd30c7d / [45924354171](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45924354171) — SUCCESS: ordered chain-stage journal evidence and doctor recovery classification.

## Recovery identity, detached cleanup and rebuild diagnosis — 2026-11-26
- 79408dff34153b984f0d6b064b2bdef49bba35e1 / [45925244311](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45925244311) — SUCCESS: boot-bound journal identity and exact committed record digests.
- fa64bb154c06867d86cc476b6e6a1bf6b81c3348 / [45925301913](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45925301913) — SUCCESS: internal detached recovery under lock and real observation gate.
- f371ab295184d8c338d4df265ae1d6296915bcb7 / [45925349339](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45925349339) — SUCCESS: combined interruption tests before second chain, during final cleanup and guard-phase refusal.
- c57e6367f862f1883d8154043a29528eeab6ec57 / [45925448910](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45925448910) — SUCCESS: read-only native rebuild drift diagnosis and simulated collision test.

## Critical-phase recovery — 2026-11-26
- 201c8eea459191939d85a25dce1eac716c5b01f9 / [45925973438](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45925973438) — SUCCESS: resume partially released temporary guards for an exact committed next policy; interrupted retry and missing-guard refusal.
- 4157cc0ed8cc091f7d1abfb6f30ae3ecae9ca16b / [45926046807](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45926046807) — SUCCESS: guarded known-subset rollback with explicit rollback_recovery and rollback_unguard phases.
- 064f3366f4b12b4b9c94757024dbdf7c024f5833 / [45926145053](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45926145053) — SUCCESS: combined mixed-policy interruption, foreign rule refusal, second interruption/retry and missing-guard refusal.
- 969fecf3a3cd49f55c5f6cea746caa7df1bb2ce2 / [45926242092](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45926242092) — SUCCESS: recover already persisted next state, distinguish normal rollback release from forward release.

## Native rebuild repair — 2026-11-26
- eb54c7c392a6795fc3881c4d7a5a21a205bd8b1e / [45926791325](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45926791325) — SUCCESS: missing-only guarded repair with dedicated journal, exact native state rechecks and no committed-state writes.
- 39ad45a2e6ab39bfc60d4d0467107dd82074bf5e / [45926826480](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45926826480) — SUCCESS: combined full rebuild, detached final, intact no-op, foreign object and interrupted repair refusal; WAN egress drift gate.
- 9f88dc335117175468c21f668c3ed66441accb72 / [45926880391](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45926880391) — SUCCESS: resume post-verification repair release and cleanup, interruption/foreign rule tests.

## Guarded repair resume and active path evidence — 2026-11-26
- b214ccd5da27da80431226de8ef5a0fe600f260a / 45927509881 SUCCESS: guarded repair resume.
- f0f4faaaa08459042bdb3a6aff99732b8c34efbf / 45927544571 SUCCESS: monotonic repair phases.
- 458230ae739c7b23c9e270ba673ceaf54d28b467 / 45927625104 FAILURE: extra closing brace in TCP endpoint list.
- e2e5822cb8df27b8cc9f7a53d7b83da7e910b5d2 / 45927660114 FAILURE: inherited syntax error; adds independent TCP fixtures.
- 574cff2f258618dc7dc9410bf992e28cd4421a51 / [45927715329](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45927715329) — SUCCESS: syntax corrected; corroboration tests.

## Explicit intent reconciliation — 2026-11-26
- 85d0f0c33d460a0115cdd80fbd9c367a252918c2 / [45928141782](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45928141782) — SUCCESS: committed preference and full profile digest; pure intent reconciliation.
- b20b2804b26b426f8c1f0ad4bbc6d97973cfb7ae / [45928201502](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45928201502) — SUCCESS: tests for add/remove/preference/profile/rebinding; stable cycle metadata checks.
- 88ffe51a48864d1282ef5e7615c79d8a98338214 / [45928265823](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45928265823) — SUCCESS: locked metadata-only executor with native audit and state recheck.
- 4e64c1827cf6df274a74c00abcb615c79f76e388 / [45928318636](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45928318636) — SUCCESS: overlay-only guard scope and orphan/invalid override refusal.

## Explicit intent transactions — 2026-11-26
- 44563f44f0893b2709f3f2868903db3bac9cbad3 / [45928768605](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45928768605) — SUCCESS: narrow explicit intent transaction and distinct journal fingerprint.
- 99b6fb3e11ac10cebc937091e66973dd4501ebe9 / [45928831422](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45928831422) — FAILURE: combined intent tests; unused import caused vet failure.
- b473923a51f7d19abf5fcf0899156c775554b0df / [45928878385](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45928878385) — FAILURE: verify retained native base and identity; inherited unused import.
- 5520d86c6978d87f8c6935e2b6b356023b352b44 / [45928907486](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45928907486) — SUCCESS: remove unused import; rerun combined intent tests.

## Changed-intent recovery — 2026-11-26
- 23d6846803e7323e91a2d69feeceef0fcc33d3f6 / [45929915691](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45929915691) — SUCCESS: dedicated intent recovery gate with exact two-side canonical policy and native audit.
- e6b8e640d3537642bd844c7249266692baadd009 / [45929959907](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45929959907) — SUCCESS: interrupted addition rollback/retry, committed release, changed intent/native/shared rule refusal.
- 2ce033d9871b8e498cb04f0231a5df97c0f2db80 / [45930009408](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45930009408) — SUCCESS: interrupted redundant-overlay rollback preserving native preference.

## Preference change with prior overlay and native return groundwork — 2026-11-26
- 359c2c632d00262e4161736955eaf490abd49830 / [45930546167](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45930546167) — SUCCESS: extend preference execution and recovery when exact prior overlay preserves previous route.
- 9954e31b06da2e650af16ed5ae75fa30f672dc4e / [45930578590](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45930578590) — SUCCESS: three-tunnel simulated preference switch, synchronous/interrupted rollback and native-only refusal.
- f73163acb7b76e68fdbd3123d77c198ef1cd84ea / [45930650238](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45930650238) — SUCCESS: pure native return eligibility and refusal tests; not integrated.

## Narrow native return and convergence design — 2026-11-26
- c315d1e5005a76e398caf847a179cbd5ec27a5ec / [45930914197](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45930914197) — SUCCESS: narrow native-main removal execution and recovery, strict native selector grammar and mark-zero dual-stack route verification.
- 22d7d187b67e5048fc003e24e7293c7edc01975b / [45930965054](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45930965054) — FAILURE: combined removal tests; failure injection not connected in fixture, two expected mismatch tests failed.
- 281d0cd2e1046665a74597869e11a05ff6258260 / [45930987432](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45930987432) — SUCCESS: correct IPv6 mismatch injection; combined removal rollback/retry/release and shared-rule preservation.
- 793da17cd344083a23eaea4dddbf174630f68061 — design-only native-only forward convergence, not implementation.

## Native-only convergence foundation — 2026-11-26
- c098142e3e4df069ef0609a186b42e44560672a0 / [45931500238](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45931500238) — SUCCESS: immutable forward payload, typed canonical proposal, read-only native split-path inspection.
- e5d5153510f17f9fcc503287a03534a836020cff / [45931533691](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45931533691) — FAILURE (unused runtime import): combined forward proposal, serialization, tamper and scope refusal tests.

- 44ff9538536434daf552d243453d27587ff6fe68 / [45931658632](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45931658632) — SUCCESS: corrected unused import in forward proposal fixture.

## Forward convergence executor — 2026-11-27
- bb5360757b8e667cc662e6cd2be21a795fe26f1a / [45931975972](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45931975972) — SUCCESS: locked forward-only executor and guarded resume.
- f14f6f9a354f1a0a2e276774c4635658f8033535 / [45932049890](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45932049890) — SUCCESS: combined success, repeated interruption, attach/release/cleanup, stale evidence and lost guard.
- c9e5d12b09e4ff4735098c3be1c5eb02c463cd0a / [45932120498](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45932120498) — SUCCESS: shared rule and retained device, persisted-before-release and partial guard refusal.

## Early forward recovery — 2026-11-27
- b06b45f5c9b6508b897bbe3dc796c7b988bd7e41 / [45932467808](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45932467808) — FAILURE: early prepare/guard resume with ordered receipts; old fixture expected all partial guards blocked.
- 5ceeaa811d42784c364856c0b9b8229b09a21942 / [45932502775](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45932502775) — SUCCESS: updated tests for repeated interruption, absent started stage, matching unconfirmed object, lost confirmed guard and legacy refusal.
- b3d698e25d6474ff36d73838bac15d06ee760dfa / [45932571028](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45932571028) — SUCCESS: read-only doctor guard receipt diagnostics.

## Early native rebuild repair recovery — 2026-11-27
- aca06cb94f79ccdcbae9e2fa931926d61a69b85c / [45932944275](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45932944275) — SUCCESS: early repair preparation and guard recovery with initial attachment and ordered receipts.
- e2e3eee9dd689a5c197f01b915fc7d4711fda180 / [45932984146](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45932984146) — SUCCESS: combined interrupted preparation, mixed initial attachments, missing confirmation and legacy refusal tests.
- 6ed21b50ffcf474e4193c4164e7443f57d69a733 / [45933022302](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45933022302) — SUCCESS: read-only doctor repair attachment and guard evidence.

## Explicit zero selection and idle lifecycle — 2026-11-27
- 879731e81fe8a6793beddc12c75bff636e8cf57f / [45933332048](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45933332048) — SUCCESS: explicit intent status, strict source fallback, boot-bound clean idle commit.
- 5bd65a8cbb33a236cb33367866ae6c1c1f315013 / [45933369583](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45933369583) — SUCCESS: source classification/fallback and zero-write idle tests; correct direct inventory return evaluation.
- 45ef5de9f8ca0c18f865733fcd0d754424fee939 / [45933453210](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45933453210) — FAILURE (unused fixture variable): pure last-host retirement plan and explicit idle activation gate.

- 3803f050243dfb485ca22d7cd063fd7b648669b6 / [45933570184](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45933570184) — SUCCESS: corrected unused fixture variables.

## Last-host retirement executor — 2026-11-27
- 135765e190eaa07e35e02c7b9babdfa7d5d0a1cb / [45934008541](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45934008541) — SUCCESS: retirement journal and guarded removal controller.
- 617b50cfec3942737d68a3ba93147b23d12f38f6 / [45934050050](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45934050050) — SUCCESS: typed canonical idle retirement gate and native dual-stack postcondition.
- 43fc99ae03d17cac27edf0ee5b32b936ea78745d / [45934090711](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45934090711) — SUCCESS: combined clean retirement, native mismatch and interrupted boundary fixtures.

## Last-host retirement rollback — 2026-11-27
- df5fdd73544e5347119628dcef78f370799ae295 / [45934491945](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45934491945) — SUCCESS: dedicated guarded retirement rollback.
- f7a38b060c0a5f2ccc74d089175febd32c59d1a1 / [45934530808](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45934530808) — SUCCESS: rollback/retry, repeated interruption, missing guard and committed-idle refusal.
- d6fced1afff9383d159e9bbca4af6fd29c5751b8 / [45934599520](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45934599520) — SUCCESS: mixed rule deletion and failed prior route verification fixtures.

## Explicit activation foundation — 2026-11-27
- f17e359cb37c73f43ea1e95a4751af61a214aec0 / [45988261177](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45988261177) — SUCCESS: explicit activation proposal, typed immutable journal and native preflight.
- 51349f03b6d1083077a16ccc7a9ec634098022b5 / [45988317997](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45988317997) — SUCCESS: retirement-to-idle-to-two-host proposal, journal round trip and refusal tests.

## Activation executor and lifecycle/scheduler foundation — 2026-11-27
- 5d8d6b406d52c04ce8c58f07ae3a6a4c01bb12b1 / [45991699754](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45991699754) — FAILURE: activation executor initial revision; incorrect observation type.
- 4f2a95ce734fd9cd46524b483b3376a8889d9fa9 / [45991767945](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45991767945) — FAILURE: activation tests; observation type corrected, unused import remained.
- 3d60f4c38ef08fe76600c171b5f7650670610c1d / [45991895288](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45991895288) — SUCCESS: corrected activation executor and combined interruption/refusal fixtures.
- e217925f5646f874c35540d5f224485c5b1a8f8c / [45991988286](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45991988286) — SUCCESS: pure advisory lifecycle classification and pending recovery priority.
- 56e290af83ce9907162a52977c08fb48476497ca / [45992145452](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45992145452) — SUCCESS: pure event filtering, generation coalescing and cadence.
- f89490694d18627d0ab02f37e3b21f02f29bd3da / [45992315512](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45992315512) — SUCCESS: boot-bound atomic mailbox and completion acknowledgement tests.

## Lifecycle inspection and serialized worker — 2026-11-27
- 0befbe1eddbd9ad7070e9b463e26f72a90977b60 / [45994181000](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45994181000) — SUCCESS: coherent read-only lifecycle inspection, active/missing/pending/foreign/busy tests.
- 6e4cc663007e7816804e974d4d568cccbc2dbeea / [45994253815](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45994253815) — SUCCESS: serialized injected worker with post-inspection and event retention tests.
- 7692197cad8722e88d56a13a05b434e0e9775834 / [45994418744](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45994418744) — SUCCESS: narrow specialist adapter and light active route simulation.
- 2383696ee39a723bdeccf0e07874cd4828ba46a1 / [45994631065](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45994631065) — SUCCESS: stable cycle bridge and state-only/structural failover rollback fixtures.
- bc64548b96ea83b6eaaaf46bfbc5ddd136d3a4d9 / [45994752641](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45994752641) — SUCCESS: require committed intent match on completion and dispatch refusal tests.

## Bound intent dispatch, combined worker and event ingress — 2026-11-27
- f007038f84ea35b5cf0e1dc39d378330d0ef2f81 / [45995441109](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45995441109) — SUCCESS: bound explicit intent selection: metadata/rollback-capable/forward-only, no executor fallback.
- 8426eddc666b470b976488e42512a69dc9d6fcb5 / [45995519758](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45995519758) — SUCCESS: intent dispatch combined failure/refusal and retry tests.
- 110ac63fbf6432b6329a01a311c03c2b21fd385c / [45995625397](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45995625397) — SUCCESS: end-to-end worker/adapter with shared simulated kernel: light check, repair, changed intent, forward and activation recovery.
- 67e5f83e7598c7c391d39512236e0457c47f3464 / [45995831139](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45995831139) — SUCCESS: cooperative worker deadline and elapsed status, bounded event ingress lock retries and cancellation tests.

## Controlled bootstrap and expanded lifecycle integration — 2026-11-27
- 83e32fb59c576edaf6f9037d0a04083826b31801 / [45997509827](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45997509827) — full CI SUCCESS: controlled absent-state bootstrap, separate decoding/recovery and worker dispatch.
- 81331df14bcdb84fa1b3903d0a75a4086631fcfa / [45997586360](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45997586360) — full CI SUCCESS: bootstrap recovery and retirement-idle-reselection combined worker fixtures.
- 6212714d54c2e885e15792c563a594cb693b7368 / [45997680003](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45997680003) — full CI SUCCESS: bind observed LAN, persisted-before-release recovery and new event during real adapter sample.

## Observed bootstrap recovery and initial-policy abort design — 2026-11-27
- 7c2aba2617d219d9d44b882abcb7ae26cef24417 / [45998746524](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45998746524) — SUCCESS: exact journal fingerprint in lifecycle inspection and locked observed bootstrap resume; same-phase changed journal, missing fingerprint and recovery LAN refusal fixtures.
- Design only: [initial-policy abort contract](docs/INITIAL_POLICY_ABORT.md). Detached-only explicit cancellation is proposed; guarded abort remains blocked. No abort executor, live CLI or hook/cron launch.

## Explicit initial-policy cancellation and observed activation — 2026-11-27
- 268f46fe77121684c5b02de5c2ef9007db4dc6a5 / [45999281254](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45999281254) — SUCCESS: explicit detached-only initial cancellation and ordered deletion receipts.
- 31d983dad3d468f8ddd61e511c90f47df3da43a8 / [45999345849](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45999345849) — SUCCESS: absent/idle prior cancellation and interruption/refusal fixtures.
- 884b6c66d97784c09079685776b10775b81a251f / [45999417032](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45999417032) — SUCCESS: worker idle activation and recovery observation binding.
- d82808563374b4aa5eef4bdcb816eee24b41d3c1 / [45999504292](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45999504292) — SUCCESS: worker cancellation isolation, guarded refusal and partial deletion recovery.
- 635fa7a5796469720b027bbbd6544a6e43bc53fb / [45999567177](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45999567177) — SUCCESS: read-only doctor fingerprint and cancellation receipts.

## Uniform observed recovery entry points — 2026-11-27
- d95cd682bae339f11187128dba0c04471f4c8f97 / [46000569194](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46000569194) — SUCCESS: locked observed recovery entry points.
- fbdf7145efad141b3be92b1549ca7daf8f0477ee / [46000649044](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46000649044) — SUCCESS: route all recovery actions through observed journal entries.
- 5ff959fb1a3db0438e7a58efc9a4ee029a5b545d / [46000707209](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46000707209) — SUCCESS: six specialist stale/absent/empty/busy/exact fingerprint integration fixtures.
- ced06ded7bc68157e8b04e489cd79517aae7754c / [46000771976](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46000771976) — SUCCESS: worker recovery mailbox preservation and missing identity refusals.

- Design only: [multiple-host and native-only retirement](docs/MULTI_HOST_RETIREMENT.md). Derive rollback eligibility per complete prior policy; mixed or native-only scope requires forward-only convergence. No expanded retirement executor yet.

## Pure expanded retirement scope — 2026-11-27
- 7a2efc5dac5b81ab846d5a544edc310b6b2d95b6 / [46007329684](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46007329684) — SUCCESS: pure canonical expanded retirement scope and idle proposal.
- 9d13dbd702608873077dcb09e1d3e8297c8d2979 / [46007404589](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46007404589) — SUCCESS: mode matrix, shared IPv6 destinations and refusal fixtures.
- 779a4bedfab86db43dbacbfb66dba055f4ed05c2 / [46007501234](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46007501234) — SUCCESS: observed connected LAN, rebound identity and real mixed committed policy advisory fixture.

## Explicit expanded retirement journal — 2026-11-27
- c435021fd0d9ab2443df2508449fe9a4982e83bd / [46008339340](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46008339340) — SUCCESS: explicit retirement mode, independent ledger/identity validation and execution barriers.
- 10514da911d3aa5d1c8c151266d00b417c46225c / [46008397826](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46008397826) — SUCCESS: canonical expanded record construction and typed decode.
- db9b91b4b278a1b2d7d3c8b045a3cb26ffbbe36c / [46008494187](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46008494187) — SUCCESS: round-trip, tampering, legacy compatibility and no-I/O refusal fixtures.
- 540c6a3bab63a701761a072ea4ad6fde24e8c01d / [46008624937](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46008624937) — SUCCESS: read-only doctor reports explicit retirement mode.

## Expanded retirement route and pending evidence — 2026-11-27
- e8ccdb6bd9994306a3574b6106423cee3e919554 / [46009304074](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46009304074) — SUCCESS: all-host route simulation with neighbor scope binding.
- 39a0939259c55ba7f83b3ad659190b60b6d1ebbf / [46009358192](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46009358192) — SUCCESS: per-family route/neighbor failure matrix.
- 94def154a795a15cd54de5b84eaed3309b7b04da / [46009451711](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46009451711) — SUCCESS: locked read-only preparation and coherent pre/post proofs.
- af136b1a55892bc0996ab09790f5557a10bb9622 / [46009526266](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46009526266) — SUCCESS: actual mixed and single-host inspection, failures and retries.
- 2ad0bc67a44481b2b24ca6fd0e15ce5fd4398c55 / [46009613256](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46009613256) — SUCCESS: read-only stage observation split from old writer.
- 6b7fe114bca8e1dcd44da2fc036bd32b1dc14f1a / [46009718610](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46009718610) — SUCCESS: pending journal inspection with committed side and repeated native/shape audit.
- 78e3312bb045fcd9d360fb8272e2382b05d1e1be / [46009779151](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46009779151) — SUCCESS: pending stage/guard/ledger and observed journal integration tests.
- ecc606eef4eed00aa2cb480a583afa56f5ed7557 / [46010005298](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46010005298) — SUCCESS: independent restored-prior route proof for all-overlay rollback.
- 69db2a4bee119a87dd74ead9214beb92ccd019d8 / [46010064443](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46010064443) — SUCCESS: rollback-specific route proof tests and forward-only refusal.

## Expanded retirement internal execution — 2026-11-27
- 45aa045226b0581027a5682c509c272e5003faf9 / [46011025406](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46011025406) — SUCCESS: explicit expanded controller entries, guarded cutover proof and per-rule deletion audit.
- 9e56a43ee49df639229ecb1024b1d3d886ad51e5 / [46011094108](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46011094108) — SUCCESS: typed gate under lock, prior/after route and phase audits.
- 7f627e833c17fc62a85bc9b73bd2abfde59c8eee / [46011206462](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46011206462) — SUCCESS: actual native/mixed/all-overlay clean execution and guarded pre/post proof failures.
- 14b7f2ddeb440b830f857b9ad7f7b9c40cb62534 / [46011276136](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46011276136) — SUCCESS: per-rule restoration audit, repeated forward and rollback interruptions.
- a6f3c3281551c2d5748ba73136c8064da73eb220 / [46011363634](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46011363634) — SUCCESS: single-host paths, early/persist boundaries, stale journal and guard loss between deletes.
- 3f8662bbff26fb824a19be118ce7c6298582b00b / [46011449514](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46011449514) — SUCCESS: guard loss between restores, second-host prior proof failure and legacy isolation.
- f0eb8582b8ed18f04ac5a3919a366f90254a26c5 / [46011556032](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46011556032) — SUCCESS: bound initial entry for future worker, observed identity refusal tests.

## Expanded retirement internal worker integration — 2026-11-27
- 2e11f43a92d41cfb32e283ee79223ec32ebbe352 / [46012209520](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46012209520) — SUCCESS: pure lifecycle expanded selection and dedicated recovery classification.
- be54e7f46e2e8ae753f6f599c787cd24fe8cde9f / [46012265573](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46012265573) — SUCCESS: worker/adapter routing with no samples and phase inspection.
- 48b5b2b3012c472e1f8ea6a19b6bdb931aacca56 / [46012323872](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46012323872) — SUCCESS: full worker recovery, idle, reselection and rollback mailbox tests.
- d99cf3a6644e470f51e931390e113c3ef624e133 / [46012426674](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46012426674) — SUCCESS: bound expanded recovery committed side and scope, doctor wording.
- 605e8a59de82b4cd66a648ac33dc08112e719369 / [46012500373](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46012500373) — SUCCESS: bound recovery refusal tests, lost guard and wrong side inspection, event during rule deletion.

## Open gates
Controlled bootstrap runs 45997509827/45997586360/45997680003 verified SUCCESS. Run 45998746524 verified SUCCESS. Initial-policy cancellation and worker idle-activation binding committed; latest CI above. All eight worker recovery actions now have explicit locked observed journal entry points; verify latest CI before promotion. Prior deadline/ingress run 45995831139 SUCCESS. Bootstrap uses common guarded initial-policy activate_* stages with Activation payload and explicit Identity.BeforeAbsent=true, raw prior null, no previous intent fingerprint, exact immutable active digest; no fabricated idle record. DecodeBootstrap and DecodeActivation reject each other's prior type. Bootstrap requires no prior, clean owned kernel, observed LAN/current selected fingerprint, fresh preferred dual-stack paths and all neighbors, exact native IPv4 source rules and simulation, no pending journal; controller stages/guards, adds IPv6 only, verifies and persists before release. Before persist prior must remain absent; persist permits absent or exact intended record, release/cleanup exact active digest only. Lifecycle routes recover_bootstrap separately; generic recovery refuses. Combined worker tests cover bootstrap failure/resume with absent record and retained event, retirement-idle-reselection, and new event during actual adapter sample. Latest CI in STATUS. No automatic rollback/abort for guarded bootstrap/activation: native selected IPv4 stays selected and unguarding IPv6 without policy can expose unmanaged native egress. Pre-guard detached-only cancellation implemented internally; no automatic worker dispatch, no route/jump/guard/state writes. Prior five cancellation/activation CIs independently verified SUCCESS. All four recovery-binding workflows verified SUCCESS. All three expanded retirement planner workflows verified SUCCESS. Explicit expanded journal mode and typed canonical evidence implemented; latest CI above. Explicit expanded internal controller, typed gate and lifecycle/worker routing implemented; legacy entries remain separate. Latest CI above. Production entry points remain gated. Guarded abort requires separate explicit zero-selection/native-main proof and remains unimplemented. Continue native-only/multi-host retirement and removal, raw empty source, identity/LAN migration, ambiguous stages. Prepare worker wake/process launch and hook/cron offline plan; physical argument verification, backup, migration and canary remain mandatory. Production gate CLOSED; no live CLI, hooks, cron or ASUS action.

## Guarded initial abort contract — 2026-11-27
Expanded retirement lifecycle offline feature complete (five preceding workflows SUCCESS). Production gate closed. New guarded initial abort evidence-only batch:
- a90b0d68a03746dbc22724f0adde04a6486f40ac / [46013350009](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46013350009) — SUCCESS: eligible original phases and guarded shape inspection.
- 5453e02f916e4d3c39fc5d8d8bd07874ece77cf9 / [46013435331](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46013435331) — SUCCESS: pure native zero scope and absent/idle prior planning.
- 03b2a56b7b3c8af5533c08cce17738ce684e1048 / [46013513032](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46013513032) — SUCCESS: all-host native main route proof under lock.
- 9d1cc5ab76f168b9d4533b50dbe471b23fc04d9b / [46013590879](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46013590879) — SUCCESS: original phase/prior matrix and refusal tests.
- 5037c966915f8529e6d3534bb7817820a7673475 / [46013707948](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46013707948) — SUCCESS: separate journal evidence and execution isolation.
- cf33b5842336032b7aeecfa8f385d5bd6b63fe6d / [46013806060](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46013806060) — SUCCESS: typed record round trip and tamper tests.
- 46d6acf32b4cfe2260d57dbe86ec904f0b0037cf / [46013903706](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46013903706) — SUCCESS: initial attachment prefix and ordered detach/release/cleanup receipts.
- b4e665027bd713a871322f3b33374335e6e28043 / [46013964453](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46013964453) — SUCCESS: phase-aware pending stage observer.
- 1e1b538a776c693871da863fd3b0b86a36129ae8 / [46014042614](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46014042614) — SUCCESS: pending receipt and live shape tests.
- dfe1ca5c64e53ff7122cd48556fba6fd4b6b9713 / [46014140432](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46014140432) — SUCCESS: locked pending typed inspection and coherent native proof.
- 68062efd5886cae32a5180f7aa5039b4264c809a / [46014198894](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46014198894) — SUCCESS: pending proof boundary and prior identity tests.

## Explicit guarded initial abort executor — 2026-11-27
All eleven previous evidence workflows verified SUCCESS. Seven code commits in new batch:
- b2a51463007130dfb3e3526b51dd5ba3f8dd54fc / [46014798666](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46014798666) — SUCCESS: explicit controller and locked inspection helpers.
- bc77b9af0350807fdae9add751035e9b5755b106 / [46014864826](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46014864826) — SUCCESS: typed observed boot/zero/prior/phase binding.
- 59800b64de5e3346391da209aced4cd3a22343d0 / [46014958125](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46014958125) — SUCCESS: complete abort and repeated interruption tests.
- 02adcc46fd91e5f14a832da8516e1efc1cdec450 / [46015024870](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46015024870) — SUCCESS: full scope audit on individual firewall cleanup deletion.
- 7b1a9ae211fba53e5c65a29ebc9463fe54d57892 / [46015093867](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46015093867) — SUCCESS: guard loss, native changes and specialist isolation tests.
- 666e6cde827881f1297b3b988149c44a297d6945 / [46015186985](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46015186985) — SUCCESS: checked cleanup partial-prefix unit test.
- 7b1620e02d82ce07cd7106caef9755beddc436be / [46015256974](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46015256974) — SUCCESS: post-success pre-receipt interruption and idempotent resume tests.

## Guarded initial abort lifecycle and Doctor — 2026-11-27
All seven previous explicit executor workflows verified SUCCESS. Five code commits in new batch:
- b74774ba87dac4bf7133f06be8ef5399b83a29ae / [46016127626](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46016127626) — SUCCESS: dedicated pending abort lifecycle and exact scope/shape checks.
- 5d09f1bc0512a4658177e336cba271d584f067bc / [46016190228](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46016190228) — SUCCESS: no-sample internal adapter/worker and doctor receipt diagnostics.
- 314cd04717d1cbdab83f959c4737eda2662f9204 / [46016260814](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46016260814) — SUCCESS: worker recovery, absent/idle, actual bootstrap failure, reselection and mailbox tests.
- 7627f0aafe14a70d2d9ddb8aa66af884573ffa24 / [46016321712](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46016321712) — SUCCESS: doctor read-only diagnostics and ineligible phase/scope tests.
- 8cf0f74f2c54bc6fae2585a1b1595f97fd481d7a / [46016384302](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46016384302) — SUCCESS: worker cancelled context and changed selection during pending abort.

## Expanded partial removal planning and proof — 2026-11-27
All five preceding abort lifecycle workflows verified SUCCESS; guarded abort offline feature complete. New advisory partial-removal batch (failures retained in history; latest combined revision must pass before promotion):
- a90c13bcb916245d638a3902bef9fe49db3b8310 / [46021340014](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46021340014) — SUCCESS: pure partial removal scope and planner.
- 7190171e80c2657d622a1c7bffa4bd0e401a89af / [46021420319](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46021420319) — FAIL (superseded): matrix embedded field literal compilation.
- 53e528c2ec40d11a5a9bff08b2ae85161bfd016a / [46021504946](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46021504946) — FAIL (superseded): combined route proof; inherited test compilation error.
- 847360392883a2105283814581f606f440cf0de2 / [46021570745](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46021570745) — FAIL (superseded): locked inspection; inherited test compilation error.
- dd95fa6f0aff4760a49d1d04eca565f566fdb7c5 / [46021619200](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46021619200) — SUCCESS: fix embedded fixture fields.
- 11810328df2263f5ac9ed7b7ae1cb54f30376a56 / [46021686438](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46021686438) — FAIL (superseded): route boundary test fixture missing temporary guards.
- c30347e20effda1c476d992dff8da753ef792064 / [46021756286](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46021756286) — FAIL (superseded): shared WAN and multi-retained matrix; inherited unguarded fixture.
- 73c39c1241ec779ba409d3cd3412a179abe5ffe5 / [46021854942](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46021854942) — FAIL (superseded; inherited unguarded test fixture): intermediate ledger retained rule invariant.
- c6b467d77dae3b5f016510dc1cb8aebc548812be / [46021897786](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46021897786) — FAIL (superseded; inherited unguarded test fixture): retained ledger invariant tests.
- 8ff897f9efbc193596e11ceb7bb934b37f185b9e / [46021950456](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46021950456) — SUCCESS: fix route fixture by installing both guards.

## Expanded partial removal journal and phase proof — 2026-11-27
Previous cumulative 46021950456 verified full SUCCESS at 8ff897f9efbc193596e11ceb7bb934b37f185b9e. Seven code/test commits in new batch:
- 514f52636bd551638631de356ab6fa4136cf7e6a / [46022965667](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46022965667) — SUCCESS: independent journal and ordered phase receipts with legacy isolation.
- 32510905a370628939cbf527c395b3d2e36cad7f / [46023020447](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46023020447) — SUCCESS: canonical immutable typed pair and advisory record.
- 89ebefea0b066a18ff6e2467c80e9e81008f1162 / [46023107694](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46023107694) — SUCCESS: structural phase observer and mandatory retained coverage.
- db96bec6c6369cb63da99ac48ab2c93ad61473a3 / [46023187489](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46023187489) — SUCCESS: journal round trip and tamper/isolation tests.
- dfd4be826d311b3c860cbd4b6117a01302ece754 / [46023254138](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46023254138) — SUCCESS: all forward stage receipt and retained coverage tests.
- 4d8e094879475985a67ec5888f2a1f86a45969a1 / [46023345054](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46023345054) — SUCCESS: locked pending inspection with committed side and proof boundaries.
- e6d4fd451ada0e020787fdfef448be697dcbc64c / [46023455655](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46023455655) — SUCCESS: pending proof boundary and persist/release tests.

## Explicit partial removal forward executor — 2026-11-27
All seven preceding journal/stage/proof workflows verified full SUCCESS at exact refs. Six new code/test commits:
- c6948be1f0f21d23c166621605e31a3a090d9344 / [46024332848](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46024332848) — SUCCESS: explicit partial forward controller and locked helpers.
- 54ade6511838211cb1ec6ce65950069d952f2a03 / [46024384827](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46024384827) — SUCCESS: typed start/resume and exact desired persist.
- 0a46f8aa172964d59fe773641c05d2b16f7d2f24 / [46024450111](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46024450111) — SUCCESS: real simulated both modes and post-rule proof failure.
- 85c0fb854087e56ae5ba1f344c361d6f72e1c460 / [46024531202](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46024531202) — SUCCESS: post-success interruption receipt and unconfirmed creation tests.
- 26d48fcde1815a19ce521dc9b28ccc136341e109 / [46024610826](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46024610826) — SUCCESS: persist boundary and external interference tests.
- 1e160799c092a383225d96fc7c77d341dbd681f6 / [46024684891](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46024684891) — SUCCESS: context cancellation, individual cleanup audit and absent creation retry tests.

## STABLE chat migration checkpoint — 2026-11-27
All six forward executor workflows verified full SUCCESS. Latest code 1e160799c092a383225d96fc7c77d341dbd681f6; run 46024684891; ARM64 preview artifact 15210334804, nexus-linux-arm64-offline-preview, sha256:5678195339bac079ed90ab54dc233a07cf805de77f7e278cbe15045f03156832 (GitHub archive metadata), 1332984 bytes. No router acceptance. Handoff infrastructure a152083fd689dac545c3dd7ea7a9c753d757ed38 adds START_HERE, standing WORKING_AGREEMENT and AGENTS/continuity updates. Next: multi-host real simulator execution and explicit reverse restoration contract, then conservative internal dispatch. Production gate remains CLOSED.

## 2026-11-27 — four-host removal simulation verified; explicit reverse groundwork pending
Four-host forward removal CI verified SUCCESS at all four exact refs: abaa0bd34974ae6b959b0b55f69abe8c9115a5f4 (46026227730), 38fa65d40e9abca48a39e5bd5bb61b3ed3fe6358 (46026269308), dc83c246fc1109f51bc9a9d1a51d9eacc30148eb (46026358883), d95209bc3a56091863c2bcfa901c88890c79bb0f (46026382061). Cumulative artifact 15212831627, 1332980 bytes, archive SHA-256 251093210d98ae0fafcba5c54ac4dea98b61b4c6cfc3a48357555433fe08640f (GitHub metadata, not locally recomputed). Actual simulated four-host bootstrap and removal, mixed native/overlay and retained WAN coverage verified. Reverse contract, structural observer and typed advisory entry now committed; six new workflows pending, see latest CHAT_HANDOFF. No reverse writer, durable reverse phase, worker dispatch or production approval.

## 2026-11-27 — reverse groundwork verified; durable reverse journal pending CI
All six prior reverse groundwork commits verified SUCCESS at exact recorded refs (46027799146, 46027845646, 46027910178, 46027950557, 46028004599, 46028030889). Cumulative f6b2fc476f8ee3f1c122f82180708e3d750f99de, artifact 15214096213, 1332968 bytes, GitHub archive SHA-256 2f375b27107bce2702d38539b6299333e1ce1f9a81dbbb1ceab5446899deba1d. Durable reverse record, phase/receipt derivation, initial observed ledger, typed pending inspector and persisted simulated receipt tests added; new CI pending in CHAT_HANDOFF. No actual reverse entry or executor, no production approval.

## 2026-11-27 — durable reverse gate verified; explicit executor pending CI
All ten prior durable reverse/binding/multi-rule workflows SUCCESS at exact refs in CHAT_HANDOFF. Cumulative 51f856094c871280bffd6ded7a3da08ba49312ba / 46031708615 all steps passed, artifact 15214548731, 1340688 bytes, GitHub archive SHA-256 fa26de14d590759f6c6916947f078599f797b67ab64cdbc0b830d56753dddea6. Internal explicit reverse controller and typed entry/resume added, with simulator interruption and refusal tests. New CI pending; no worker/CLI integration or production approval.

## 2026-11-27 — explicit reverse validation: failure isolated, correction pending
CI 46033112828, 46033133386, 46033174119 SUCCESS. Last green code 3035afa238d5118bdaf01add58abdd437a8e6a11, artifact 15215638017, 1340700 bytes, GitHub archive SHA-256 5df5ab6b522d688faeaec11fe197faba7e7c84081b8470160408e7a6ecc51494. CI 46033214588, 46033235730, 46033261517 failed the same TestPartialReverseStopsOnRestoredProofFailure assertion at line 107; global marked-route failure also affected retained host, correctly blocked entry at partial_verify rather than reaching partial_reverse_verify. 715bb4f69e17a868dceddbd7da36531526ace411 fixes test scope only, asserting early refusal and isolated removed-host failure. Additional independent tests at dcf15ff61e64929150ba6693d2fb798ca7bdf24a and 9ac325d8fb01ee9e474a1b8804522fdd3f30853b exercise four-host executor and changed journal/committed record. All new CI pending; not STABLE.

## 2026-11-27 — scoped reverse proof green; multi-host monitor correction pending
46042128744 SUCCESS at 715bb4f69e17a868dceddbd7da36531526ace411, artifact 15220388113 (1340702 bytes), GitHub archive SHA-256 7497c5ea935419adf2b95435f79885f0abb838cccb4d81244bf3f8a209965039. 46042166652 and 46042212600 failed same test monitor assertion: read-only ip -4 rule show misclassified as mutation, no failure in other tests reported. 258ceadd84bbe426c73cb585841163cf3ec2104b fixes callback only, explicitly ignores show and retains unexpected mutation checks. Added exclusive IPv6 mark execution/resume and changed observed deletion-side tests. New cumulative CI pending.

## 2026-11-27 — explicit reverse validated; partial lifecycle diagnostics pending
46045537271, 46045603674, 46045630971 SUCCESS; cumulative 3bcc159364c966eefea6efd9925ac99c9d11f558 all verification steps passed. Artifact 15223091434 (1340700 bytes), GitHub archive SHA-256 7cb8cb6f7e76c9c4c578049d999c7008dde801b223e171f2ccc901014d1df520. Earlier failing fixture runs superseded by cumulative green. New structural lifecycle diagnostic reports pending partial phase/mode/committed side, exact journal fingerprint and specialist inspection choices; ordinary proposal remains blocked, no sample/dispatch/authorization. Six new code/test commits pending CI.

## 2026-11-27 — lifecycle diagnostic CI correction and worker refusal coverage
46047443849 and 46047470568 SUCCESS; last green b1420c59c7eab1a6ed2d86e655f00fcec0103b89, artifact 15223168562 (1340696 bytes), GitHub archive SHA-256 b5e43de95b48621f182229ba5f4196fbd299eb5f675f95ca28fe0cf620f28e21. 46047427618, 46047483520, 46047495422 passed vet and ordinary tests but timed out at Go's default 10m race package deadline in internal/cycle, in three different running tests (no reported race). 46047515372 failed vet due to unused control import in new test. Fixed import cbb801bbfb6e0a381a5cc35def4a52ffe7b2b5d7; 5245b61d7b0bfd91232c87c8dc8c9af6028c30e6 sets full race suite package timeout 25m and CI job timeout 40m without skipping tests. 7f2e7b86515e0852efb1f066d399a710bd1e5c7a and 7a32276226b0f83c29f925793542dad2c1258ced add independent worker refusal tests. New CI pending, no production timing change.

## 2026-11-27 — lifecycle/worker isolation validated; specialist selection pending
46049572069, 46049601903, 46049617904 SUCCESS, all verification steps including full race detector with 25m package limit. Cumulative 7a32276226b0f83c29f925793542dad2c1258ced, artifact 15224792049 (1340697 bytes), GitHub archive SHA-256 87db7e6c2b34019ef995da421faf764c45b584e4a6ac2e148c3ad4232b7af6b7. Prior failures superseded. Added typed explicit read-only specialist selection, exact lifecycle structural stage and locked observation, no default/fallback, zero result on failure. Tests for choices, stale identity/stage, busy lock, forward proof failure, native change during proof and cancellation. New cumulative CI pending.

## 2026-11-27 — specialist inspection validated; bound execution pending
All six workflows 46052451427, 46052461964, 46052480734, 46052506873, 46052518372, 46052545886 SUCCESS. Cumulative fbdfc8db3f755f8e5172c70cd0abe26f81efd964 passed all checks including race; artifact 15226016895 (1340703 bytes), GitHub archive SHA-256 d890376c47286cce1642ccde9ca6526eff91f5d74cd9e896158d5d7b7b48f690. New internal explicit execution choices bind complete selected specialist evidence under existing controller writer lock. First audit matches exact stage, digest and full fresh selected evidence; subsequent audits retain existing phase-specific checks. Tests for both choices/deletion sides, interrupted reverse resume, changed structure/committed side, no fallback. Six new workflows pending. No worker/CLI dispatch or production.

## 2026-11-27 — bound pending execution validated; initial entry pending
46056074347, 46056096203, 46056111721, 46056147136, 46056169298, 46056186055 SUCCESS; cumulative e708050297d8557ed5196e3ef956cda2b519996c passed all checks including full race. Artifact 15227820396 (1340699 bytes), GitHub archive SHA-256 cb8c54c7069d0e0fe0286b035ebf8cbd184b79f162bdc0bf7f9eeed800db84dc. Added explicit initial partial entry using exact lifecycle and full route proof under writer lock; canonical original timestamp preserved, no automatic selection. Additional pending writer admission and initial entry interference tests. New cumulative CI pending. Existing ordinary intent dispatch unchanged; no worker/CLI activation or production.

## 2026-11-27 — initial entry validated; exclusive lifecycle routing pending
46060047737, 46060062329, 46060085061, 46060103758 all SUCCESS; cumulative 6a7125e76fbbd436693ee99d46b939505f0337d3 passed all checks. Artifact 15228874014 (1340701 bytes), GitHub archive SHA-256 c1bbd1d86dacce42192ff3a0b299b2db4528ab291fdfc734627c977995062844. New lifecycle action plan_partial_removal for strict retained subset, no health sample, explicit entry required. Mixed removal/addition/preference and invalid scope blocked; generic ExecuteIntent refuses removal. Worker retains events and does not dispatch new action. Direct historical IntentGate.Execute remains separate compatibility path and needs review before claiming all internal writer entrypoints exclusive. Five new workflows pending.

## 2026-11-27 — exclusive lifecycle routing validated; historical entry closure pending
46063291644, 46063303899, 46063344729, 46063357677, 46063373921 SUCCESS. Cumulative fbf5c1eae1f1f06846c82d397e3e3ec2fd8c8264 passed all checks including race; artifact 15230377570 (1340699 bytes), GitHub archive SHA-256 d421287e8ac6e11eaa03ae4bdb8932b32bccac4667fe37f7aff0ff04368dfa3e. Ordinary direct IntentGate.Execute and intentObserver now refuse new removals, including missing members with forged change labels; metadata commit independently refuses removal under lock. Historical protocol creation moved to test-only adapter, existing recovery implementation unchanged. Tests verify refusals and historical recovery followed by explicit dedicated retry. Four new CI workflows pending. No production entry or hardware operation.

## 2026-11-27 — legacy closure validated; manual evidence contract pending
46066873494, 46066908598, 46066923572, 46066940580 SUCCESS. Cumulative 57129d5f38e35124705af2c277c224a8bf5e6752 passed all checks; artifact 15232520137 (1340702 bytes), GitHub archive SHA-256 f03fd0ae2fbb1f5a7f7def3e975c1b3be3df958682db733de82f453dcf32f0ce. Added offline unified manual contract for initial/forward resume/reverse start/reverse resume, explicit inspection and separate matching execution, versioned bounded canonical evidence, fingerprint/profile/target binding and existing writer-lock reproof. Tests for wire round-trip, invalid input, replay, interruption, forged evidence and mailbox preservation. Six new CI runs pending. No operational CLI, worker activation or hardware changes.

## 2026-11-27 — manual evidence contract validated; boundary matrix pending
46071809265 SUCCESS; 46071839935 failed TestManualPartialInitialWireAndExecution on formatted RawMessage exact comparison, corrected by ba65b5b; 46071859990, 46071876106, 46071891405, 46071908423 SUCCESS. Cumulative eb8ec354aa2d62e286774f8a7659ff7700b4305f passed vet, tests, full race, plan smoke and ARM64 build. Artifact 15234502131 (1340702 bytes), GitHub archive SHA-256 f1d83762b49afd7ed557c8edc6d42e2577562094b0db010b7fb3afe88061276c. New test-only coverage: ten forward interruption boundaries, seven reverse interruption boundaries, final completed receipt recovery, four-host forward matrix, multi-rule shared tunnel/WAN reverse interruption, forward-only refusal. Six new CI runs pending. No operational or hardware change.

## 2026-11-27 — manual boundary matrix validated; offline operator review pending
46075122441, 46075141427, 46075152020, 46075163369, 46075182756, 46075200264 SUCCESS. Cumulative c10e3d30edd559f8c46e0073439ce06753603536 passed all checks; artifact 15236096839 (1340699 bytes), GitHub archive SHA-256 d5a3fc886de6150270cd98bab6846f0d905972c854377e5002c765e55480736a. Last CI elapsed 27m51s; cycle package normal 226.560s and race 1341.995s. This is simulator suite runtime, not measured router operation latency. Added pure operator availability/review/confirmation validation with bounded summary, recorded proof boundary and explicit matching choice; no live writer or CLI. Reused full phase/multi-host matrix for presentation tests rather than duplicating setups. Three new workflows pending.

## 2026-11-27 — operator review validated; confirmation-bound entry pending
46078524403, 46078552680, 46078568850 SUCCESS. Cumulative 33c706c7b5b9c106afcafc1020b408f71ad4c5ac passed all checks; artifact 15237386701 (1340696 bytes), GitHub archive SHA-256 c06f2e643b581a03a8366a0183db95e6e9ba50f884d4cc2da080a6d4eb084f6c. ExecuteManualPartial now requires ManualPartialConfirmation rather than operation alone, validates exact decoded evidence and confirmation before adapter/lock admission, then delegates only to the existing selected lock-bound specialist. No alternate unconfirmed manual wire entry. All wire/boundary and worker fixtures migrated atomically; new refusal tests cover missing acknowledgements, wrong fingerprint/choice, busy lock and native drift. Code commit 14bf011909bb66f709777cd933a47b7d659893ea; full CI pending. No live CLI, firmware or production change.

## 2026-11-27 — confirmation-bound entry validated; offline review CLI pending
46081998870 SUCCESS at 14bf011909bb66f709777cd933a47b7d659893ea; all checks passed; artifact 15238537080 (1340701 bytes), GitHub archive SHA-256 b3978d18b8d8440e6ec270f30bf2e2c020d53938b374557a8ea94ff5b1adbcb8. New atomic code/test/docs commit a9d0600915e87e829abca6f0daaf2dfc0a54b629 adds partial-review --input FILE|- --fingerprint SHA256, offline only. Bounded private regular file or stdin, canonical hash verification, bounded 2048-byte advisory JSON, sanitized errors, no writer/runner/lock/worker or export. Synthetic CLI boundary tests and existing real simulated contract tests complement each other. Full CI pending; no local or hardware test.

## 2026-11-27 — offline review CLI validated; private export pending
46084945922 SUCCESS at a9d0600915e87e829abca6f0daaf2dfc0a54b629; all checks passed; artifact 15239202895 (1369582 bytes), GitHub archive SHA-256 64039d79a2d87f0efff5b505db9f2bd1d9d842990f071dad2d85b08d6aabe778. Atomic commit f9e3f66fe8bb1ee62b7d40c52caea9ed3095ec57 implements internal private export of already collected evidence: exact review/fingerprint, 0700 UID-owned directory, 0600 canonical file, pinned directory descriptor via Linux procfs, fsync and atomic no-replace publication. Tests include actual simulator initial/pending evidence round trips, unsafe paths/permissions, concurrent same-name publication and CLI review compatibility. CI pending. No CLI export/capture, firmware or production change.

## 2026-11-27 — private export validated; offline operator preparation pending
46088195846 SUCCESS at f9e3f66fe8bb1ee62b7d40c52caea9ed3095ec57; all checks passed; artifact 15240219368 (1369779 bytes), GitHub archive SHA-256 c5f1048d11c7138c5208fdbc610e87b89125c33654b8db0810a10b434a278c97. Atomic commit 362a1f5d5482b5a81e1d9ae65979390e4c267c02 adds partial-options and partial-prepare-confirmation. Both consume saved selected evidence, reuse bounded private input and sanitized 2048-byte output. Structural alternatives require separate inspection, explicit matching operation and both acknowledgements required; no execution or live capture. Existing durable phase/multi-host fixtures extended, CLI boundary tests added. Full CI pending; no local or hardware tests.

## 2026-11-27 — operator preparation validated; physical diagnostic groundwork pending
46091030868 SUCCESS at 362a1f5d5482b5a81e1d9ae65979390e4c267c02; all checks passed; artifact 15241259105 (1376162 bytes), GitHub archive SHA-256 484f6a31180a2ba693a075eecb4be900ff3afa5dbc45f9fcf0d83c74d964e060. Atomic commit 96bdc544ebf96c64cd80f274fc8460683687d42e adds passive host-check, sanitized doctor-summary with Linux process/child rusage and elapsed time, recorded partial direction/mode in doctor, and proposed physical read-only validation protocol. No native commands in host-check; doctor-summary uses existing doctor only. Tests for metadata, missing paths/tools, privacy, blocked pending status, argument refusal, output bound and measured usage. Full CI pending. No physical tests, transfer or production changes; filesystem writes/semantics and hardware timing remain unverified.

## 2026-11-27 — passive diagnostics validated; exact preview artifact verified
46093971606 SUCCESS at 96bdc544ebf96c64cd80f274fc8460683687d42e; artifact 15242624356 (1383049 ZIP bytes), SHA-256 0cc2f4cc4f52c28cd2065a402d77ad64f11cc1bc7a394611112964d433b06470. Downloaded and independently inspected exact ZIP bytes in engineering container; three expected members, exact commit.txt, matching binary SHA-256 dd865d5e5bb1437bcebe14abb00c85b08865c3faed6876fda07df217d0622f9e, 3408024-byte static ELF64 AArch64 executable, Go 1.23.12 linux/arm64 CGO_ENABLED=0 exact clean VCS revision. No execution. Atomic commit 5b0d00b1ff2ad9c13c467761d184957ea7b6e4c6 adds offline Python verifier, negative tests and CI ZIP/Go build-info checks; full CI pending. Concrete physical admission candidate and limited procedure documented; no router access, transfer or acceptance. Physical scope requires explicit approval.

## 2026-11-28 — preview verifier validated; diagnostic runner isolation pending
46096356398 SUCCESS at 5b0d00b1ff2ad9c13c467761d184957ea7b6e4c6; all existing checks and new ZIP/build identity verification passed. Artifact 15243813063 (1383047 bytes), GitHub archive sha256:5157d82d06135d4759847de9fea23e5c80ba2709dd8bfe4ab410f934dc07932a (metadata only, not independently downloaded this round). New atomic commit b71075c7098a696fa68bc35763a55f325a657c6b adds DiagnosticRunner to inspect, doctor and doctor-summary, strict command/argument grammar, no ping or arbitrary NVRAM reads, 5s per command, 2 MiB combined output cap and bounded pipe cleanup; discards failed/oversized evidence, no execution fallback. Rank unchanged. Tests cover exact legitimate shapes, forbidden commands and subprocess success/failure/overflow/cancel using only test executable. Full CI pending. No local or hardware tests, transfer or physical approval inferred.

## 2026-11-28 — isolated native runner validated; bounded local reads pending
46102122683 SUCCESS at b71075c7098a696fa68bc35763a55f325a657c6b; full existing checks and artifact verification passed. Artifact 15247210391 (1387673 bytes), archive sha256:0d5679b4c703f5911c8c9a8de93586410e887f7fd82284b50e2f518addbf93ca (metadata only). Atomic commit 79b151f025e6424a34c0696f8b4e610f5992f624 adds exact native diagnostic file allowlist, bounded stable regular-file reads, final-component no-follow/nonblocking opens, strict distinction between initial absence and read failure, and common private state/journal read protection with existing 2 MiB bounds and typed validation. Save size includes terminal newline. Tests cover fixed path scopes, regular/private files, special files, oversize and proc boot ID on CI, store/journal refusal and existing cumulative simulator. Full CI pending. No local or hardware tests, no schema/write-order/worker changes, no physical transfer or approval inferred.

## 2026-11-28 — bounded local reads CI fixture failure corrected
46105337160 at 79b151f025e6424a34c0696f8b4e610f5992f624 FAILED in go test ./...: TestStoreLocalReadRefusesUnsafeFiles, localread_test.go:14, runtime directory not private. Go vet passed; other packages including systemio passed; race/build/artifact checks skipped. The newly added test fixture did not explicitly chmod t.TempDir() to 0700 before Store.Save. Test-only fix f6837fc48594013ac6db5788474f4c499f35e749 sets the fixture directory mode to 0700 and checks error. No production logic or safety checks relaxed. Replacement full CI 46105777842: in_progress/pending. Last green b71075c, artifact 15247210391. No local tests or router actions.

## 2026-11-28 — bounded local read protection validated; exact F0/F1 candidate verified
46105777842 SUCCESS at f6837fc48594013ac6db5788474f4c499f35e749; full suite, race, ARM64 and archive identity passed. Artifact 15248445613, 1389790 ZIP bytes, SHA-256 2612274d37c3fcb00d8e037999c4f02239aaae1cae5ce36258da7fb7087e0917. Actual downloaded ZIP independently checked in engineering container: exact three regular members, commit.txt exact, binary SHA-256 e66660d92a5a8577d72ab62e5d5170ee3ebbc4708dbdbc1313dddd42ef8d5b2e, 3473560 bytes, ELF64 AArch64 static executable, Go 1.23.12 linux/arm64 CGO_ENABLED=0 GOARM64=v8.0 exact clean VCS revision. No binary execution. F0/F1 staged admission documented at 277c846fc84708065e9a33e13e696ce32cf66088. F0 passive native observations only, no transfer; F1 workstation verification and separately scoped RAM-only binary transfer/version identity after F0 review. No new code or CI needed for docs. No physical approval, measurements or router activity. Production closed.

## 2026-11-28 — F0 AUTHORIZED; ready for new chat; deferred service-aware target study
Operator explicitly authorized first physical batteries, to begin in the next chat; reaffirmed full standing offline engineering autonomy and feedback, observe before optimizing. First action: provide docs/PHYSICAL_F0.md command batch, operator runs native passive metadata only and returns output. No repeat approval for F0. F0 not performed; F1 RAM-only transfer/version requires separate scope after F0 review. No production or legacy changes. Frozen candidate f6837fc48594013ac6db5788474f4c499f35e749, 46105777842 SUCCESS, artifact 15248445613 (ZIP 1389790 bytes, SHA256 2612274d37c3fcb00d8e037999c4f02239aaae1cae5ce36258da7fb7087e0917; binary 3473560 bytes, SHA256 e66660d92a5a8577d72ab62e5d5170ee3ebbc4708dbdbc1313dddd42ef8d5b2e); actual archive/binary hashes reconfirmed this turn. No pending code CI. Operator requested future study of generic ICMP targets vs service-relevant quality for PS5, OLED C2, laptop; current decisions/history individual but shared ranking. docs/SERVICE_AWARE_MEASUREMENT.md records required deferred study, no endpoint/code changes or F0 delay.


## 2026-11-28 — F0 executed, partial evidence; F0-B pending
Operator supplied completed F0 console output. Sanitized facts: productid RT-AX88U_PRO, odmpid RT-AX88U_Pro, firmware 3.0.0.6 build 102.9 extend 0 (banner 3006.102.9_0), aarch64, kernel 4.19.183; all exit 0. df -k /tmp exit 0: tmpfs, mounted on /tmp/mnt, 509256 KiB total, 3872 used, 505384 available. stat missing (127); shell command builtin unavailable (127), not proof sha256sum absent. Capacity appears sufficient for pinned 3473560-byte binary, but exact RAM scratch location and checksum availability remain unresolved. No write semantics, RAM consumption or runtime acceptance established. Operator current network/legacy status not yet supplied. No code/CI changes, transfer or execution. F0-B passive supplemental block in docs/PHYSICAL_F0.md is next; review actual output and operator status before separate F1 approval. No production or legacy changes.


## 2026-11-28 — F0-B native technical checks PASS; operator admission outstanding
F0-B supplied by operator: all five calls exit 0. /tmp and /tmp/mnt exist; /proc/mounts identifies / as squashfs and /tmp as tmpfs, and reports two tmpfs entries for /tmp/mnt. type and which both identify /usr/bin/sha256sum; BusyBox v1.25.1 sha256sum --help succeeded. Initial missing stat/command are native shell utility limitations, not missing kernel functionality or missing checksum support. Use /tmp directly, not /tmp/mnt, for a prospective fresh private scratch directory; verify current free space/mount and checksum operation before transfer/launch. Earlier df associated /tmp with /tmp/mnt, so do not assert exact /tmp capacity without rechecking. No writes or binary execution yet; no filesystem durability or resource acceptance inferred. Operator reports permanently attached USB drive with Entware available and Diversion installed; optional auxiliary tooling permitted if truly needed, no mandatory Entware dependency and no USB/Entware/Diversion changes. No installation needed for F0. Current network stability and MWG6/AVP/other adaptive controller status still need explicit operator statement (Diversion report is not proof of legacy status). F0 technical admission passes; full admission pending that statement. Then obtain separate F1 scope for workstation verification, newly created private RAM directory, transfer of exact pinned binary only, checksum and version-only execution. Transfer method to match operator's actual client. No host-check until version reviewed. Candidate f6837fc48594013ac6db5788474f4c499f35e749, CI 46105777842, artifact 15248445613 unchanged; no new code/CI or active probes. Production closed.


## 2026-11-28 — F0 PASS; F1 AUTHORIZED and PREPARED
Operator explicitly confirms MWG6 active, AVP disabled, no other adaptive controller, stable network; WinSCP selected. F0 complete. Operator authorized temporary RAM transfer, SHA-256 and exclusive nexus version execution. New docs/PHYSICAL_F1.md (a716ec0756438d8529088e43223bc945d8bcfcf1) gives actual workstation hash checks, fresh private /tmp/nexus-f1-f6837fc scratch, strict mount/capacity preflight (16 MiB provisional transfer headroom only), binary-mode WinSCP transfer, no overwrite, exact checksum gate then version only. If df cannot prove actual scratch mount /tmp, stop and review; earlier /tmp/mnt result remains relevant. Live CI 46105777842 full success and artifact 15248445613 metadata exact candidate f6837fc48594013ac6db5788474f4c499f35e749 reconfirmed; version source emits identity JSON only. No new code, new CI, or router activity performed by assistant; F1 evidence outstanding. No host-check, cleanup, legacy change or production authorization. Next: review F1-B/F1-D console evidence and any transfer problems; no repeat F0 or F1 approval.


## 2026-11-28 — F1 transfer observed; df gate false rejection; simplified retry prepared
Operator supplied F1-D log: private scratch /tmp/nexus-f1-f6837fc mode 0700 exists, regular non-symlink nexus present (shell passed path/file checks); df reported tmpfs 509256 KiB total, 7240 used, 502016 available, mounted on /tmp/mnt. The exact df mount-column test stopped the block before SHA-256, chmod or version. This is an admission-script issue, not binary failure; actual mount identity remains to be checked from /proc/self/mountinfo. Do not redownload, recreate scratch, retransfer or clean up. Operator requests less redundant integrity checking; one trusted pinned SHA-256 at router before first execution of each new binary is sufficient for this physical preview workflow; optional workstation checks, no mandatory repeated ZIP/binary hash/size checks. Preserve CI artifact identity, private RAM scope and explicit execution gates. New F1-D2 uses mountinfo exact /tmp tmpfs rw executable and rejects direct scratch/file mounts, then one hash, chmod 700, version only. No execution yet; no code/CI change. Next review F1-D2 result; no F2 until identity verified.


## 2026-11-28 — F1 PASS; first native ASUS execution; F2 prepared, approval pending
Operator supplied F1-D2 console evidence: mount=/tmp fs=tmpfs options=rw,relatime; F1 checksum PASS; actual nexus version JSON commit=f6837fc48594013ac6db5788474f4c499f35e749, stage=offline-preview, version=0.1.0-dev; version_exit=0. The exact SHA-256 gate and chmod 700 succeeded; first native ARM64 execution confirmed, no Entware used. Prior df mount-column rejection resolved by mountinfo. Existing private scratch /tmp/nexus-f1-f6837fc/nexus retained. No transfer, hash repetition, cleanup, install, active probes or legacy changes needed. No code change or new CI; pinned run 46105777842 and artifact 15248445613 unchanged. F1 proves binary identity and launch, not routing, resource acceptance or production. Next F2 only: separately scoped read-only host-check (no native subprocess commands, no file writes per documented contract), use existing verified binary, collect JSON and individual exit code; review before F3 doctor-summary. Operator's prior authorization was version-only; F2 requires explicit operator assent, no repeat F1 approval. Proposed operator command: `/tmp/nexus-f1-f6837fc/nexus host-check; printf 'host_check_exit=%s\n' "$?"`. Stop if network concerns or binary/path changed. Production closed.


## 2026-11-28 — F2 PASS; first host-check physical sample; F3 prepared
Operator executed existing verified /tmp/nexus-f1-f6837fc/nexus host-check and supplied complete JSON and host_check_exit=0. Host schema 1, linux, binary/kernel arm64, expected_arm64=true, cpu_count=4. All eight executable candidates found (ip,wg,nvram,iptables,ip6tables,cru,ping,ping6). All three filesystem roles observed: proc=proc, runtime=tmpfs, persistent=ubifs, each read_only=false; proc_descriptor_directory_observed=true, all_metadata_observed=true. Correct boundaries filesystem_write_semantics_tested=false, native_tool_behavior_tested=false, apply_enabled=false. Usage sample elapsed_us=1359; self observed user_cpu_us=3569 system_cpu_us=1784 peak_rss_kib=3664; waited_children observed user/system/peak RSS all zero; cumulative_cpu_and_peak_rss=true. CPU/RSS are process lifetime cumulative/peak, elapsed is internal diagnostic before output; not directly comparable windows, not aggregate memory or production cycle timing. One sample only, no performance budget or packet proof. No Entware used, no code/CI change, no configuration mutation indicated. Candidate f6837fc48594013ac6db5788474f4c499f35e749, run 46105777842, artifact 15248445613 unchanged. Next F3 only: operator assent for one read-only doctor-summary invocation on existing verified binary; native read commands with bounded context and possible incidental route lookup effects; no rank/ping, apply, writes, install, legacy change or cleanup. Command `/tmp/nexus-f1-f6837fc/nexus doctor-summary; printf 'doctor_summary_exit=%s\n' "$?"`. Review JSON and exit code, including nonzero as evidence; no automatic repair or repeat until reviewed. No full doctor output requested. F4 repeats only after F3 review. Production closed.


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


## 2026-11-28 — F3-B reviewed; operator authorizes early legacy removal; M0 prepared
F3-B actual output: exit=2, 14 issues: one private/unknown issue, one legacy cron, two legacy firewall findings (ip6tables/filter and mangle), five potential mark conflicts --set-xmark 0x10000/0xf0000, five legacy hooks (firewall-start, wgclient-start, wgclient-stop, service-event-end, services-start). No attribution of the unknown issue or exact ownership from count alone. Operator explicitly requests removing AVP-vNext and MWG6 now, before Nexus activation; supersedes eventual-only timing. Native ISP IPv6 may resume for selected clients during the gap; no promise of leak protection or imminent production readiness. Preserve native Merlin, VPN Director, WGC/DNS/kill switch, amtm/Diversion/Entware and reference repos. Read actual legacy source: Allukardh/AVP-vNext cmd/avpctl/main.go implements lifecycle remove then restore-base (exact recorded owned rules under lock); Allukardh/Merlin-WireGuard-IPv6 tools/maintenance/uninstall.sh requires preflight exact five hooks and readable status, lifecycle disable --apply, remove --apply, lifecycle remove --apply, postchecks before purge. Script uses command -v unavailable in current shell, so plan direct original installed binaries only after M0 review; no blind run/purge. Backup externally first (NVRAM/JFFS/USB as applicable, legacy releases, hooks, native baseline; private, never upload); verify actual installed versions/status and no active writer. M0 read-only inventory and backup are next; removal/purge separate dependent steps with operator executing, no repeated approval for already authorized legacy retirement, but do not bypass safety or infer Nexus production approval. No router mutation in this turn; no code/CI change. F4 deferred until post-retirement F3 rerun and remaining issue investigation. Existing verified preview unchanged.


## 2026-11-28 — M0 inventory PASS; M1/M2 prepared conditional on backup and interim IPv6 acceptance
Actual M0 operator log: AVP 0.6.0-dev ebefa532bb34 linux/arm64, built 2026-09-23; binary_ready=true, hook_installed=false, hook_exact=false, cron_present=false, cron_exact=false; current release 0.6.0-dev and previous 0.5.1-dev dec4dc3e1071. MWG6 0.2.0-dev 7c4a7c4961124ac0b01688f3bc110486aaa61b7b, BinaryReady=true, Enabled=true, all five known hooks Exists/Installed/Exact=true, status exit=0. All M0 commands returned 0. Operator did not separately confirm external backup or temporary native IPv6 acceptance in uploaded log. Source at exact deployed refs checked: AVP lifecycle already absent, restore-base clears recorded owned rules under control lock and resets state; MWG6 lifecycle disable, remove and lifecycle remove require --apply and use common lock. Prepared concise conditional M1/M2 sequence using installed Go binaries, no kit transfer, no duplicate AVP lifecycle removal while already absent. Execute only once operator has verified external backups (settings, JFFS/releases/shared hooks, USB as applicable) and accepts possible native ISP IPv6 during gap; local IPv4 SSH, no competing manual changes. No purge yet. Stop at first error; inspect evidence before retrying. Following successful removal, run existing Nexus doctor-summary to establish post-removal baseline, even if blocked; then review absence of legacy objects and residual paths before M3 scoped purge. No mutation yet, no code/CI changes, Nexus production closed.


## 2026-11-28 — M1/M2 PASS; F3 clean-baseline PASS; M3 residual inventory prepared
Operator actual M1/M2 log: AVP restore-base returned removed_rules=0, state_reset=true. MWG6 lifecycle disable returned Enabled=false and all five hooks still exact, remove --apply returned removed=true, lifecycle remove returned Enabled=false and all five hooks Exists=true Installed=false Exact=false. Both command PASS labels observed. Subsequent actual Nexus doctor-summary exit=0, schema 1, discovery_complete=true, native_audit_ready=true, selected_devices=2, tunnel_count=5, WAN4/WAN6 coverage true, state/journal absent, drift/forwarding not_observed, issue_count=0, checks_passed=true, packet_delivery_verified=false, apply_enabled=false. All 14 prior issues disappeared; exact cause of the previously redacted issue is not known. F3 passes its clean native audit scope, not packet/production acceptance. Usage elapsed_us=70385; self user_cpu_us=20171 system_cpu_us=3361 peak_rss_kib=4268; waited children user_cpu_us=15757 system_cpu_us=41571 peak_rss_kib=4268; observed=true cumulative_cpu_and_peak_rss=true. Total CPU 80860 us vs previous 127440; elapsed 46.1% lower in one before/after sample, no causal benchmark or runtime budget. No code/CI change; pinned preview unchanged. M3-A next: inventory only known legacy exclusive persistent/runtime paths, check named processes and remaining priority/chain/cron indicators, without printing raw network data; do not remove shared hooks or purge until inventory and external backup confirmed. Operator executed conditional retirement but backup availability and actual client connectivity remain not separately confirmed. No purge yet. M4 final audit after purge, F4 repeats thereafter; no active probes or Nexus apply authorized. Production closed.


## 2026-11-28 — M3-A PASS; M3-B + M4 prepared, not performed
Actual M3-A operator log reviewed: /jffs/addons/avp contains only current/previous symlinks into its releases and releases directory; /jffs/addons/merlin-wg-ipv6 contains current symlink into its releases, releases and qa; /tmp/avp contains locks only; /tmp/.mwg6-control.lock is a regular file; /tmp/mwg6 absent. Top-level inventory matches known exclusive legacy components. pidof avpctl and mwg6 both exit=1, no matching process reported. reserved_ipv6_rules=0, filter_mwg6_references=0, mangle_mwg6_references=0, legacy_cron_references=0; M3-A complete. Combined with earlier successful scoped original removals and clean Nexus F3, no active legacy component found in performed checks. External backups and actual client stability still not separately confirmed; operator must have external backup before destructive purge. M3-B removes only the four explicitly inventoried legacy paths, with narrow no-symlink/physical directory and no nested mount guard; no glob deletion or shared hook editing. M4 same batch verifies path absence and runs existing Nexus doctor-summary. Do not rerun original uninstall or remove other addon/native paths. No active probes, new code/CI, Nexus apply or router mutation by assistant. After actual M4 and client stability evidence, prepare F4. Candidate f6837fc48594013ac6db5788474f4c499f35e749 unchanged.


## 2026-11-28 — M3-B/M4 PASS; legacy retirement completed; F4 prepared
Actual operator log: M3-B PASS; all five exact paths absent (/jffs/addons/avp, /jffs/addons/merlin-wg-ipv6, /tmp/avp, /tmp/.mwg6-control.lock, /tmp/mwg6). M4 doctor-summary exit=0; schema=1, discovery_complete=true, native_audit_ready=true, selected_devices=2, tunnel_count=5, wan4_coverage=true, wan6_coverage=true, state/journal absent, drift/forwarding not_observed, issue_count=0, checks_passed=true, packet_delivery_verified=false, apply_enabled=false. Usage elapsed_us=70303; self user_cpu_us=17320 system_cpu_us=6495 peak_rss_kib=4272; waited_children user_cpu_us=21602 system_cpu_us=33219 peak_rss_kib=4272; both observed=true, cumulative_cpu_and_peak_rss=true. CPU sum=78636 us; not simultaneous aggregate RSS. Prior clean sample 70385 us (82 us difference); two clean samples, not a distribution or causal benchmark. Legacy scoped runtime retirement and file purge verified; external backups and actual client connectivity/Diversion behavior not separately confirmed by operator log. Request operator confirmation alongside F4 result; do not claim client packet delivery. No need to repeat legacy checks, hash or transfer while same private RAM binary remains. Candidate f6837fc48594013ac6db5788474f4c499f35e749, run 46105777842, artifact 15248445613 unchanged. F4 prepared: five sequential host-check/doctor-summary pairs with 1s interval between pairs, one process at a time; report all output and individual exit codes; stop on nonzero or network concerns. Operator assent by execution; only if network stable. No active probes, apply, installation, cleanup or new CI/code. Compute ranges and medians for elapsed, self CPU, waited-child CPU and individual peak RSS after actual log; no speculative performance acceptance thresholds. Production closed. Next after F4 evidence: review physical-read-only acceptance and roadmap, prepare separately scoped next offline/physical steps; do not infer production approval.


## 2026-11-28 — F4 PASS (five pairs); M5-A hook-content review requested
Actual operator F4 log read and parsed: five host-check and five doctor-summary JSON records; all ten exit 0; F4 complete. All host samples metadata complete, arm64/Linux, 4 CPUs, eight native tools, proc/tmpfs/ubifs; no tested write semantics or tool behavior. All doctor summaries discovery_complete/native_audit_ready/checks_passed=true, selected_devices=2, tunnel_count=5, both WAN coverages true, state/journal absent, drift/forwarding not_observed, issue_count=0, packet_delivery_verified=false, apply_enabled=false. Exact candidate unchanged. Actual samples below, columns elapsed_us/self_cpu_us/waited_child_cpu_us/self_peak_rss_kib/child_peak_rss_kib/total_cpu_us:
- host: 218/4106/0/3676/0/4106; 211/3980/0/3696/0/3980; 214/3945/0/3688/0/3945; 210/4001/0/3688/0/4001; 216/3943/0/3688/0/3943.
- doctor: 67034/23851/54857/4576/4576/78708; 71207/23688/56648/4776/4776/80336; 69307/24304/56404/4848/4848/80708; 74906/25406/58068/5012/5012/83474; 71284/23982/57506/5036/4728/81488.
Min/median/max: host elapsed 210/214/218 us, self CPU 3943/3980/4106 us, self RSS 3676/3688/3696 KiB, child CPU/RSS zero. Doctor elapsed 67034/71207/74906 us; self CPU 23688/23982/25406 us; child CPU 54857/56648/58068 us; total CPU 78708/80708/83474 us; self RSS 4576/4848/5036 KiB; child RSS 4576/4776/5012 KiB. Cumulative CPU lifetime and individual peak RSS, not instantaneous load/aggregate memory. Small observational sample, not production workload, soak or packet proof. F0–F4 passive diagnostic batteries completed. No optimization justified solely from these results. Operator has not separately reported backups/client connectivity/Diversion status.
Operator noticed nine files in /jffs/scripts screenshot and requests review of contents and only necessary hooks retained. Screenshot shows wgclient-stop, wgclient-start, services-start, service-event-end, firewall-start all modified 13:22 on 2026-11-28 (during MWG6 removal); services-stop, service-event, dnsmasq.postconf, post-mount predate removal. Actual AVP historical baseline docs/MERLIN_HOOK_BASELINE.md (Allukardh/AVP-vNext main) from 2026-09-22 confirms four scripts: services-stop and post-mount amtm/Entware, service-event and dnsmasq.postconf Diversion; services-start absent then. Current content unknown; five recently modified hooks are potential empty/shebang-only remnants, not proven. M5-A read-only review all regular scripts and byte counts; redact secrets before sending. Do not delete or edit until actual contents reviewed; preserve any third-party/custom functional hooks and shared content. Only remove exact verified inert legacy remnants, with external backup, in later scoped operator batch. No router mutations or code/CI changes this turn; production closed. Next: review M5-A evidence, then prepare targeted cleanup if justified, and choose next Nexus engineering gate after this housekeeping.


## 2026-11-28 — M5-A PASS; M5-B targeted empty-hook cleanup prepared
Operator explicitly reports Diversion and amtm OK. Actual M5-A console log inspected: all nine scripts listed, five (firewall-start, service-event-end, services-start, wgclient-start, wgclient-stop) each exactly 10 bytes and body #!/bin/sh with terminating newline only. Inert remnants, safe candidates for targeted removal after preserving external copy; no functional code to retain. Other four contain active expected historical integration: dnsmasq.postconf 74 bytes (Diversion post-conf), service-event 102 bytes (Diversion webui), post-mount 65 bytes (amtm mount-entware), services-stop 59 bytes (amtm rc.unslung stop). Preserve all four unchanged. Do not infer historical hash equality solely from visible content. Operator requested clean JFFS with only necessary hooks. M5-B proposed batch checks all five remain ordinary non-symlink files and exactly shebang-only, then deletes precisely these five and lists remaining hooks. No broad deletion, no alteration to four necessary scripts, no reboot. Copy the five files externally first if not covered by existing backup. Backup status not separately confirmed. After actual output, M5 can close; F0–F4 already PASS, no repeated diagnostic necessary absent changes to functional code. No router mutation by assistant, no code/CI change, production still closed. Next review M5-B result and continue next engineering gate.
