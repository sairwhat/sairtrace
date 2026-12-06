# ADR 0016: Phase 6B detection coverage and workstation redesign

- Status: Implemented and locally verified on `feature/phase-6-threat-detection`; authorized read-only Galaxy A71 core-service scans are recorded in [TESTING](../TESTING.md). Native UI scan and rendered Light/Dark visual acceptance remain pending; Phase 6 merge and Phase 7 are not authorized.
- Date: 2026-12-06.
- Approval: The owner authorized Phase 6B stabilization, detection improvements, fixture development, UI redesign, documentation, and branch commit/push after rejecting Phase 6A. The owner withheld Phase 6 acceptance, merge, and Phase 7.

## Context

The owner's Galaxy A71 Smart Scan completed with 475 installed packages, 12 permission inspections, zero APK metadata inspections, 463 applications with no detail inspection, no APK transfer, and 7.8 seconds. The then-current scheduler selected APK metadata only after permission combinations; no app qualified in that run. The UI was rejected for spacing, hierarchy, theme contrast and generic controls. The owner asked for better identity coverage, synthetic and APK fixtures, a substantial interface redesign, both-theme verification, and real Quick/Smart/Deep evidence without indiscriminately increasing bounds.

## Decision

Keep existing Quick/Smart/Deep attempt, time, aggregate transfer, staged-file, process-output, parser and concurrency limits. Continue to collect the package-manager inventory as a lightweight, profile-scoped baseline. Split Smart's four metadata attempts across capability-triage and a rotating inventory sample independent of permission results; split Deep's twelve in the same manner. Both lanes prioritize third-party apps, then updated-system, system and unknown. Reuse valid APK metadata under the existing session/profile/package/version/update-time cache. A scan still samples and may leave most apps uninspected.

Add stable `SAIRTRACE-IDENTITY-001/v1` for a successfully extracted blank/whitespace-only label or missing/fully transparent icon. This emits a low-level review observation, not a concealment or malware verdict. Keep confirmed paired appearance/access combinations at their existing thresholds. Framework-owned or unavailable Chrome icon resources, unsupported formats, output limits, parser failures and stale data cannot satisfy absence evidence. Missing launcher activity, sideloading, app kind, permission requests and system designation remain neutral alone.

Use `NotInspected` when both detail sections were skipped; keep `InsufficientEvidence` for attempted or unsupported/failed/partial evidence. Preserve independent section results and separate scan coverage counters.

Add `crates/sairtrace-core/tests/fixtures/detection-scenarios.tsv` as a sanitized data-driven core regression set. Add `fixtures/android-detection-lab`, a benign source-only Android project with label, icon, launcher, permission, background-service and special-access variants. No fixture APK is built or installed on the personal phone. APK-level validation requires an isolated emulator or dedicated device. The current host has Build-Tools 36 but no Android platform package or Gradle command; SDK package enumeration also failed on a host AppData lock/permission error, so no SDK packages or licenses were modified.

Replace the rejected generic presentation with a compact master-detail inventory table and revised scan workflow, separate Simple/Advanced information depth, and coherent Light/Dark/System tokens. Use local Button/Badge/Input/Select/Tabs components; Radix Select/Tabs provide accessible interactions and Lucide supplies consistent iconography. Use the local Windows system font stack. Keep 100-row pagination; do not add TanStack Table/Virtual until measurements show this bounded page model is insufficient.

## Alternatives considered

- **Raise metadata limits or retrieve every APK:** rejected; transfer, time, storage and privacy costs remain high.
- **Require a permission/access combination before resolving any identity:** rejected; it missed all APK-level concealment observations in the reported scan.
- **Lower detection thresholds or classify a single identity condition as malicious:** rejected; one direct resource observation is only a low-level review item.
- **Treat extraction failure/framework reference as a missing resource:** rejected; unavailable and unsupported states remain explicit.
- **Keep metadata inspection at zero on Smart when triage is empty:** rejected; the independent rotating sample now fills its bounded budget.
- **Add a generic dashboard or virtualization engine:** rejected; the current desktop master-detail table renders at most 100 rows.
- **Install fixtures on the personal A71:** rejected; APK-level fixture validation belongs on an isolated emulator or dedicated test device.

## Consequences and limitations

Smart can inspect up to four APK sets within its 256 MiB aggregate transfer cap and six-minute deadline; Deep up to twelve within 768 MiB and fifteen minutes. The scheduler sample rotates but does not guarantee each package will be inspected in one scan or within a fixed number of scans. Android user-profile and package-visibility restrictions remain.

The Rust evidence fixtures exercise expected rules and classifications but are not a validated malware dataset. No accuracy, sensitivity, specificity or false-positive rate is claimed. The Android fixture project cannot yet be built on the current host and must not be installed on the personal phone. Native screenshot/API limits may constrain independent visual verification; automated tests do not replace owner review. Phase 6 remains unapproved and unmerged; Phase 7 is unauthorized.

## Dependency and visual review

Added `@radix-ui/react-select`, `@radix-ui/react-tabs` (MIT) and `lucide-react` (ISC). They are used through small local components and icon mapping. Existing `@testing-library` packages remain test-only. No runtime shadcn package exists; shadcn is used as a source-composition approach with customized local components and Radix primitives. Exact versions are pinned in `pnpm-lock.yaml`. The system-font stack avoids remote requests and bundled-font redistribution. TanStack Table/Virtual was evaluated and deferred for the current 100-row bound.

## References

- [Detection model and budgets](../DETECTION.md)
- [Architecture](../ARCHITECTURE.md)
- [Requirements](../REQUIREMENTS.md)
- [Threat model](../THREAT_MODEL.md)
- [Design system](../DESIGN_SYSTEM.md)
- [Test fixtures](../../crates/sairtrace-core/tests/fixtures/detection-scenarios.tsv)
- [Benign Android fixture project](../../fixtures/android-detection-lab/README.md)
- [Verification evidence](../TESTING.md)
