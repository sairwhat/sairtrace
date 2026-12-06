# Architecture decision records

Status: Accepted direction = explicitly agreed high-level choice; Proposed = detailed design awaiting review; Superseded = replaced by a later ADR. Owner acceptance of a high-level choice does not automatically authorize implementation details or phases.

| ADR | Decision | Status |
| --- | --- | --- |
| [0001](0001-stack.md) | Rust + Tauri and independent core | Accepted direction |
| [0002](0002-local-rootless.md) | Local, rootless ADB-first | Accepted direction |
| [0003](0003-safety-and-evidence.md) | Explainable detection and safe mutation | Accepted direction; detailed policy proposed |
| [0004](0004-distribution.md) | Windows-first and GitHub Releases | Proposed |
| [0005](0005-storage.md) | Local SQLite and minimal retention | Proposed |
| [0006](0006-phase-zero-build-identity.md) | Temporary build identifier and Windows icon | Proposed implementation defaults; owner review pending |
| [0007](0007-phase-zero-toolchain.md) | Pinned Phase 0 toolchain and dependency baseline | Proposed implementation baseline; owner review pending |
| [0008](0008-phase-one-shell-design.md) | Phase 1 shell, design tokens and UI testing approach | Proposed implementation details; owner review pending |
| [0009](0009-adb-provisioning-and-session-binding.md) | User-managed ADB provisioning, typed operations and transport-session binding | Implemented and owner-approved for Phase 2 (2026-12-04) |
| [0010](0010-phase-three-application-inventory.md) | Batched, profile-scoped, read-only package inventory | Implemented and owner-approved (2026-12-04) |
| [0011](0011-phase-four-apk-metadata.md) | User-managed AAPT2, bounded local APK extraction, icon rendering and descriptive certificate fields | Implemented, owner-approved and merged (2026-12-04) |
| [0012](0012-phase-five-permission-analysis.md) | Typed, read-only, profile/session-bound permission and special-access analysis | Owner-approved and merged with Phase 5 to `main` (`f374861`, 2026-12-05) |
| [0013](0013-phase-five-adb-output-reliability.md) | Bounded, section-isolated Android response parsing with safe diagnostics | Owner-approved and merged with Phase 5 to `main` (`f374861`, 2026-12-05) |
| [0014](0014-phase-six-threat-detection.md) | Independent deterministic detection and bounded Quick/Smart/Deep scans | Authorized; implementation and local verification complete on feature branch; device/UI verification and owner acceptance pending (2026-12-05) |
| [0015](0015-phase-six-a-scan-ipc-diagnostics-and-workstation-ux.md) | Command-scoped scan progress, structured diagnostics, and initial workstation UX | Phase 6A implementation recorded; superseded for component dependency and visual direction by ADR 0016; acceptance pending |
| [0016](0016-phase-six-b-detection-and-workstation-design.md) | Permission-independent metadata sampling, identity evidence, harmless fixtures, and workstation redesign | Authorized; implementation and acceptance pending on the Phase 6 branch (2026-12-06) |
| [0017](0017-phase-six-c-frontend-presentation.md) | Desktop workspace presentation, source-owned Radix primitives, and isolated synthetic preview | Visual direction accepted as baseline (2026-12-06); Phase 6D refinements and Phase 6 acceptance pending |
| [0018](0018-phase-six-c-evidence-collection-feasibility.md) | Evidence-collection options and proposed hybrid companion/ADB direction | Proposed for owner review; no architecture replacement authorized |
| [0019](0019-phase-six-d-apk-preflight-fairness.md) | Read-only APK size preflight and fixed per-candidate scan transfer shares | Implemented under authorized Phase 6D; proposed for owner review; existing scan limits unchanged |
| [0020](0020-android-package-inventory-fallback.md) | Android 10 installer-attribution fallback and device-session failure reconciliation | Implemented under authorized Phase 6D stabilization; owner review and Phase 6 acceptance pending |

New ADRs should record context, alternatives, decision, consequences, status and approval reference. Do not silently rewrite accepted decisions; supersede when needed.
