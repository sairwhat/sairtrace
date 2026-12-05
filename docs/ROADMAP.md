# Roadmap

Phase 0 was explicitly approved and merged on 2026-12-03. Phase 1 (Desktop Application Shell and Design System) was owner-approved and manually accepted on 2026-12-03, then merged to `main` as `c2279fe`. Phase 2 (ADB Integration and Device Management) was owner-approved and merged to `main` as `93d56c5` on 2026-12-04. Phase 3 (Application Inventory and Inspection) was owner-approved and merged to `main` on 2026-12-04. Phase 4 (APK Metadata and Resource Extraction) was approved and merged to `main` as `8ffad62` on 2026-12-04. Phase 5 (Permission and Special Access Analysis) was separately authorized on 2026-12-04; Phase 6 and later remain **not authorized**. Keep implementation and approval separate; record date, commit and evidence for each gate. Later requirements may be moved only with explicit review.

| Phase | Deliverable | Exit criteria |
| --- | --- | --- |
| 0 Foundation | **Owner-approved and merged.** Repo/environment audit, workspace, minimal Tauri build, docs, CI | Local checks, native debug build, and Windows CI passed; no device mutation or scanner; unresolved decisions recorded |
| 1 Shell/UI | **Owner-approved, manually accepted and merged** (`c2279fe`). Navigation, design tokens, Simple/Advanced shells, state components | Local keyboard/state tests and native window resize check passed; no device fixtures or fake live results |
| 2 ADB | **Owner-approved and merged to `main` as `93d56c5` (2026-12-04).** Secure Platform-Tools discovery, typed execution, explicit serial + transport-session selection, connection monitoring and supported metadata | Simulated authorization/multiple/offline/disconnect/session-change/timeout/cancellation tests; real USB read-only smoke; in-app selected-session disconnect invalidation; reconnect recovery; compatibility plan and measured performance baseline |
| 3 Inventory | **Owner-approved and merged to `main` on 2026-12-04.** Per-user read-only package inventory, filtering, details, launcher visibility and explicit evidence gaps | Fixture + device comparisons; disabled/no-launcher/partial coverage; profile limitations visible; stale inventory rejected across session changes |
| 4 APK metadata | **Owner-approved and merged to `main` as `8ffad62` (2026-12-04).** Base/split APK metadata, localized labels/icons, signer inspection and bounded local caching | Benign fixtures with blank/normal/adaptive resources; malformed/oversized inputs safely rejected; tool/license plan; Galaxy A71 read-only verification |
| 5 Permissions | **Authorized on 2026-12-04; implementation in progress on `feature/phase-5-permission-analysis`; unmerged.** Typed profile-scoped requested/granted/denied/unknown permission evidence and read-only special access/AppOps analysis | Known fixture grants, denials, special access, unsupported/unknown and malformed output; session/profile invalidation; Galaxy A71 Android 13 read-only verification; native debug build; no permission/AppOps mutation |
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

- Phase / branch / commit: 0 Foundation / `feature/phase-0-foundation` / implementation commit `c8c60cf`; merged to `main` as `980f3e2`.
- Authorization (date and scope): Owner authorized Phase 0 on 2026-12-03 for environment/repository preflight, foundation implementation, checks, documentation, commit and push. The initial authorization excluded Phase 1 and merge; both were separately approved on 2026-12-03.
- Implementation status: Implemented, owner-approved, and merged to `main`.
- Checks and evidence: See [TESTING](TESTING.md); GitHub Actions run 47023360504 passed on commit `9dc860e`.
- Limitations / unresolved decisions: No ADB/device capabilities; Windows release-profile build exceeds available memory; project license, production identity/icon, target minimum OS, distribution and signing remain open.
- Owner acceptance (date and scope): Approved 2026-12-03; Phase 0 implementation accepted and merge to `main` authorized and completed.

## Phase 1 record

- Phase / branch / commit: 1 Desktop Application Shell and Design System / `feature/phase-1-shell-design-system` / implementation `0c7cbcc`; merged to `main` as `c2279fe`.
- Authorization (date and scope): Owner authorized Phase 1 on 2026-12-03; Phase 2 was separately authorized on 2026-12-03.
- Implementation status: Implemented, manually accepted, owner-approved and merged to `main`.
- Checks and evidence: See [TESTING](TESTING.md); keyboard/state tests, local frontend checks, Tauri debug build and native resize smoke passed.
- Limitations / unresolved decisions: No Android device features were included; screen-reader testing was not recorded; design identity remains provisional.
- Owner acceptance (date and scope): Approved 2026-12-03; manual UI acceptance completed; merge to `main` authorized and completed.

## Phase 2 record

- Phase / branch / commit: 2 ADB Integration and Device Management / `feature/phase-2-adb-device-management` / implementation `091b2d8`; merge commit `93d56c5`.
- Authorization (date and scope): Owner authorized Phase 2 on 2026-12-03: secure ADB discovery/validation and provisioning evaluation; typed execution with timeout/cancellation/errors; device states, selection, monitoring and supported metadata; UI integration and setup guidance; automated simulated-response/failure tests and real-device smoke where available. Application inventory, threat detection, permission modification, app removal, Phase 3 and later are excluded.
- Implementation status: Implemented, verified, owner-approved and merged to `main` on 2026-12-04.
- Checks and evidence: 22 workspace tests passed with one build job and test debug symbols disabled. The native Tauri debug build passed with one build job and dev debug symbols disabled. The running app rediscovered the reconnected phone and did not restore the old selection; the measured startup, discovery, metadata, idle memory and polling results are in [TESTING](TESTING.md). Earlier formatting, Clippy and frontend checks remain recorded there.
- Limitations / unresolved decisions: Only Samsung Galaxy A71 on Android 13/API 33 was exercised; the runtime baseline is from one development host and is not a performance target. Platform-Tools output without a stable `transport_id` is listed but cannot be selected. SairTrace does not cryptographically authenticate ADB; the host signature was checked manually. No ADB binary will be bundled or downloaded by the app; distribution remains subject to legal review.
- Non-blocking technical debt: avoid repeating ADB executable validation every polling interval; investigate event-driven discovery with `adb track-devices`; measure desktop memory with release builds when appropriate to the distribution phase.
- Owner acceptance (date and scope): Approved 2026-12-04; Phase 2 implementation accepted and merge to `main` authorized and completed as `93d56c5`.

## Phase 3 record

- Phase / branch / commit: 3 Application Inventory and Inspection / `feature/phase-3-application-inventory` / implementation `9b5b1d5`.
- Authorization (date and scope): Owner authorized Phase 3 on 2026-12-04 for typed, read-only, per-user application inventory in the independent Rust core, bounded/cancellable collection, explicit unknown and partial states, launcher visibility, inventory UI, automated tests and read-only verification on the authorized Galaxy A71 running Android 13. APK extraction, icons/labels, threat scoring, permission changes, disabling and removal were excluded from Phase 3.
- Implementation status: Implemented, automatically verified, manually accepted in the desktop application, owner-approved and merged to `main` on 2026-12-04. Implementation commit: `9b5b1d5`.
- Checks and evidence: 37 Rust workspace tests (36 ADB adapter, 1 Tauri host) and 20 frontend tests pass; Clippy, formatting, typecheck, lint, Vite and native Tauri debug build pass. The Rust inventory service completed a read-only live scan on the selected Galaxy A71: one primary profile, 475 packages, complete result and 85 launcher-visible packages. The owner manually verified the inventory interface. Redacted aggregate evidence is in [TESTING](TESTING.md).
- Limitations / unresolved decisions: Only the primary profile on Samsung Galaxy A71 / Android 13 / API 33 has been observed. Package labels/icons and maliciousness judgments were out of scope. Android package visibility and version-dependent dumpsys formatting remain limitations.
- Owner acceptance (date and scope): Approved 2026-12-04. The owner confirmed ADB was working and manually verified and accepted the application inventory interface; merge to `main` was explicitly authorized and completed.

## Phase 4 record

- Phase / branch / commit: 4 APK Metadata and Resource Extraction / `feature/phase-4-apk-metadata` / implementation `5ce7c89`; final verification `e77e532`; approval record `ea07bfe`; merge commit `8ffad62`.
- Authorization (date and scope): Owner authorized Phase 4 on 2026-12-04 for local, read-only APK label/icon/resource/manifest/signer inspection, bounded caching, inventory UI integration, automated tests and verification on the authorized Galaxy A71. Threat scoring, permission changes and application removal remained out of scope. Phase 5 was separately authorized on 2026-12-04.
- Implementation status: Implemented, verified locally and through read-only service and owner-operated desktop UI checks, owner-approved and merged to `main` as `8ffad62` on 2026-12-04.
- Checks and evidence: 60 Rust workspace tests, Clippy with warnings denied, formatting, the 22-test frontend check after the latest UI copy change, incremental native Tauri debug build after that change, visible startup, an adaptive-icon read, and a three-split metadata read are recorded in [TESTING](TESTING.md). No GitHub Actions run was triggered.
- Limitations / unresolved decisions: Only one Android 13 Galaxy A71 primary profile has been exercised. Larger APK/resource outputs exceeded configured limits; the split-installed Calendar app returned a neutral missing-icon state and used its package fallback. Minimum SDK metadata was unavailable on successful device reads. The owner says the Wallpaper services icon appears different from the expected device icon; the comparison reference was not provided, and the package has no launcher activity. Direct dependency license expressions were checked, while transitive notices/provenance and SDK redistribution terms remain distribution decisions. Do not accept SDK terms or select a project license on the owner's behalf.
- Owner-recorded non-blocking technical debt (2026-12-04): improve adaptive icon rendering fidelity; evaluate safe bounded extraction of larger APKs and resource tables; add cryptographic APK signature verification beyond descriptive certificate metadata; distinguish genuinely missing resources from unsuccessful resource extraction.
- Owner acceptance (date and scope): Approved 2026-12-04; Phase 4 implementation accepted and merged to `main` as `8ffad62`.

## Phase 5 record

- Phase / branch / commit: 5 Permission and Special Access Analysis / `feature/phase-5-permission-analysis` / implementation baseline `d77ca1e`, permission stabilization `25ae0a8`, APK extraction fix `3ae863e`; the follow-up verification record is below and in [TESTING](TESTING.md).
- Authorization (date and scope): Owner authorized Phase 5 on 2026-12-04 for typed read-only permission inspection in the independent Rust core; requested/granted/denied/unavailable/unsupported/unknown states; supported AppOps and special-access inspection; profile boundaries; provenance; Simple/Advanced UI; cancellation, session invalidation and bounded execution; automated tests and Galaxy A71 / Android 13 verification. Permission changes, AppOps changes, disabling services/admins, removal, threat scoring and Phase 6 are excluded.
- Implementation status: Implemented with permission and targeted APK metadata reliability fixes on the feature branch. The read-only device responses and local regression tests are recorded in [TESTING](TESTING.md). Owner acceptance and merge are pending. The incremental native debug build passed on 2026-12-05 after the existing SairTrace process was closed.
- Checks and evidence: Includes sanitized Samsung Android 13 AppOps regression data, bounded six-application permission sweep, targeted APK compatibility and transfer measurements, partial-result/error diagnostics, workspace tests, frontend checks, Clippy and formatting. The latest native debug build passed; a five-package Galaxy A71 metadata verification passed with two icon-only partial results, and sampled Chrome extraction memory was recorded. See [TESTING](TESTING.md). No remote CI was triggered.
- Limitations / unresolved decisions: Only the primary profile on one Galaxy A71 / Android 13 was exercised. Android/OEM output and profile visibility vary. Special-service declarations may not be visible in resolver output; AppOps can be shared by UID; the always-on VPN setting does not prove a live tunnel; battery exemption evidence is device-wide. Some states remain unknown in all six swept permission reports. APK transfer now streams to disk and avoids unnecessary splits, but a selected base APK is still fully transferred to support local AAPT2 and file-backed ZIP/signer analysis. Remote byte-range/partial-ZIP extraction remains unimplemented. Inventory optional-probe failures still collapse limit/parse details into generic unavailable issues. No threat classification is performed.
- Owner acceptance (date and scope): Pending; owner approval and merge are not implied by Phase 5 authorization.
- Targeted desktop-error stabilization (2026-12-05): APK metadata failures traced to the old 64 MiB per-file / 128 MiB aggregate transfer caps for Chrome and rejection of `/system/framework/` paths for the core `android` package. Bounded APK limits and path validation were updated with sanitized-device regressions and safe Advanced Mode diagnostics. Local verification passes; the rebuilt executable starts, but its frontend could not be confirmed through host-side WebView capture/automation. Phase 5 remains pending owner-visible UI verification and acceptance; no merge or Phase 6 work is authorized.
- Targeted APK extraction architecture review (2026-12-05): the remaining Chrome resource failure was the unchanged 20,000-row parser cap (requested icon rows 13,835/15,166; response 22,926 rows / 3,179,945 bytes), not APK transfer size or the 8 MiB output cap. Selective parsing now stops after requested rows, while framework icon references return an explicit partial result. A separate Android Settings read reached the unchanged 8 MiB output cap (observed 8,388,609 bytes). ADB stdout now streams to a short-lived staged file; metadata reads the base plus at most one locale split, and the remaining aggregate budget is enforced during each stream. The follow-up five-package Galaxy A71 pass returned 5/5 results (Chrome 15,895 ms, Settings 14,307 ms, Calendar 3,063 ms, Google Play services 15,821 ms, Wallpaper services 3,645 ms). Chrome retained metadata with its framework icon warning. A Chrome request sampled 53.8 MiB working set / 43.1 MiB private bytes at 100 ms intervals. The incremental native Tauri debug build and staged-file cleanup regression passed. Full methodology and limitations are in [TESTING](TESTING.md). Phase 5 remains pending approval; Phase 6 remains unauthorized.

## Phase record template

- Phase / branch / commit:
- Authorization (date and scope):
- Implementation status:
- Checks and evidence:
- Limitations / unresolved decisions:
- Owner acceptance (date and scope):
