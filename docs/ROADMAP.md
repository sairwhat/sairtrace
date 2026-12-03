# Roadmap

Phase 0 implementation is complete on `feature/phase-0-foundation` and awaits owner acceptance. Phase 1 and later phases remain **not authorized**. Owner approval is required before merge or next phase. Keep implementation and approval separate; record date, commit and evidence for each gate. Later requirements may be moved only with explicit review.

| Phase | Deliverable | Exit criteria |
| --- | --- | --- |
| 0 Foundation | **Implemented; owner acceptance pending.** Repo/environment audit, workspace, minimal Tauri build, docs, CI | Local checks and native debug build passed; initial CI setup issue corrected and rerun pending; no device mutation or scanner; unresolved decisions recorded |
| 1 Shell/UI | Navigation, design tokens, Simple/Advanced shells, state components | Keyboard/resizing checks; clearly labeled fixtures only; no fake live results |
| 2 ADB | Tool discovery, explicit USB device/session selection, capabilities, safe runner | Multiple/unauthorized/offline/disconnect tests; real USB read-only smoke test; compatibility plan and measured performance baselines |
| 3 Inventory | Per-user package listing, filtering, details, protection signals | Fixture + device comparisons; disabled/no-launcher/partial coverage; profile limitations visible |
| 4 APK metadata | Base/splits, labels/icons/locales, signer/hash inspection | Benign fixtures with blank/normal/adaptive resources; malformed/oversized inputs safely rejected; tool license plan |
| 5 Permissions | Declared/granted/special access probes | Known fixture grants and denial/unsupported states verified; no permission mutation |
| 6 Detection | Versioned rules and evidence UI | Deterministic results, benign controls, missing-data handling, no auto-remediation |
| 7 Trace | User-started activity correlation | Controlled ad-like activity fixture, competing app/overlay cases, timeout/cancel/disconnect, inconclusive state; no surveillance |
| 8 Remediation | Preview, confirmation, protected targets, stop/disable/enable/uninstall | Durable journal and minimal recovery handling already present; fixture/emulator mutation tests including ambiguous failures; no personal-phone mutation by default |
| 9 History/recovery | History, reconciliation, safe re-enable, retention/export | Crash recovery without replay; redaction and deletion tests; restore limitations explained |
| 10 Advanced APK | Optional deeper static analysis and local APK selection | Bounded parser, false-positive controls, signatures; no APK execution |
| 11 Reputation | Optional privacy-gated lookup if approved | Separate ADR, provider terms, explicit consent, offline unaffected; skip if rejected |
| 12 Hardening | Threat-model review, performance and compatibility | Adversarial fixture suite, dependency/license audit, measured budgets and supported matrix |
| 13 Packaging | Windows installer, tool acquisition, signing/update decision | Clean machine install/uninstall, provenance/terms, signed update tests if enabled; no release yet |
| 14 Release | Docs, support, security reporting, release artifacts | Owner approves release, license/signing/distribution gates resolved, checksums and release notes |

Linux/macOS and wireless support are later work unless explicitly scheduled and validated. Release blocking requirements in REQUIREMENTS.md cannot be skipped by declaring a phase complete. If real-device access is unavailable, report blocker; do not substitute emulators for OEM compatibility claims.

## Phase 0 record

- Phase / branch / commit: 0 Foundation / `feature/phase-0-foundation` / implementation commit `c8c60cf` (follow-up CI correction is recorded in Git history).
- Authorization (date and scope): Owner authorized Phase 0 on 2026-12-03, including environment/repository preflight, foundation implementation, checks, documentation, commit and push; no Phase 1 or merge.
- Implementation status: Implemented; owner acceptance pending.
- Checks and evidence: See [TESTING](TESTING.md); GitHub Actions setup correction is pushed next and the rerun result remains pending.
- Limitations / unresolved decisions: No ADB/device capabilities; Windows release-profile build exceeds available memory; project license, production identity/icon, target minimum OS, distribution and signing remain open.
- Owner acceptance (date and scope): Pending.

## Phase record template

- Phase / branch / commit:
- Authorization (date and scope):
- Implementation status:
- Checks and evidence:
- Limitations / unresolved decisions:
- Owner acceptance (date and scope):
