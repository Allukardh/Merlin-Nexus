# Merlin Nexus — canonical chat handoff

**PREPARED / code committed — 2026-11-27.** Production gate CLOSED. Prior retirement CIs 45934008541, 45934050050, 45934090711 all SUCCESS. Dedicated retirement rollback implemented, initial vet/unit PASS, latest CI below. Reactivation remains pending. Operator authorizes offline development and later controlled legacy removal. No ASUS actions. Single adaptive dual-stack destination, intentional WAN performance-first, modern profiles, gaming-aware staging, DNS resolved per operator. Native kill switch only if necessary after replacement validation.

## Exact refs
Starting main c02f622c15caa80abd5b46a899276f4da618a12f. Latest code d6fced1afff9383d159e9bbca4af6fd29c5751b8.
- df5fdd73544e5347119628dcef78f370799ae295 / [45934491945](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45934491945) — vet/unit PASS; full CI pending: dedicated guarded retirement rollback.
- f7a38b060c0a5f2ccc74d089175febd32c59d1a1 / [45934530808](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45934530808) — vet/unit PASS; full CI pending: rollback/retry, repeated interruption, missing guard and committed-idle refusal.
- d6fced1afff9383d159e9bbca4af6fd29c5751b8 / [45934599520](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45934599520) — pending at checkpoint: mixed rule deletion and failed prior route verification fixtures.
Previous CI history in STATUS; frozen refs and succession notices in docs/PROVENANCE.md. No archive/deletion.

## Next atomic action
Verify rollback runs 45934491945/45934530808/45934599520, fix failures before promotion. Previous retirement runs 45934008541/45934050050/45934090711 full SUCCESS. RollbackRetirement accepts only guarded retire_rules/detach/verify with exact prior committed digest and same explicit zero native intent; dedicated monotonic rollback/rollback_release/rollback_cleanup phases, exact known subset restoration, both guards intact until prior route simulation verified, preserve prior state without rewriting it, remove only temporary chains. No rollback after persist phase (including before-state persistence uncertainty) or early prepare/guard; forward entry refuses rollback phases. Reconcile again because user zero selection remains. Native-only retirement and empty source still gated. Next explicit reactivation plan from clean idle, with exact idle digest, new selected identity and fresh dual-stack base, shared lock and distinct journal; no implicit reset or generic bootstrap assumptions. Then native-only retirement, identity/LAN changes, bootstrap recovery, native conflicts, lifecycle/coalescing/scheduler, installer/migration and physical acceptance. Failure may leave affected device blocked; bounded recovery and operator status remain mandatory. No live CLI or ASUS action.

## Recovery
README → STATUS → CONTINUITY_LOG → this file → ROADMAP and ARCHITECTURE. Compare actual HEAD/runs/artifacts; resume first incomplete gate. No secrets/backups in Git. Preserve original known-good bundles. Preview CLI read-only; do not install/enable as controller.
