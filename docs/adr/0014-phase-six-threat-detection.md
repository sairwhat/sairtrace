# ADR 0014: Deterministic threat review and bounded scans

- Status: Authorized; initial implementation commit `24bb70d` and the Phase 6B continuation are on `feature/phase-6-threat-detection`; owner device/UI acceptance and merge remain pending.
- Date: 2026-12-05.
- Approval: The owner authorized Phase 6 implementation, read-only Galaxy A71 verification, and branch management. This ADR records the implementation decision; it does not authorize merge or Phase 7.

## Context

SairTrace has typed package inventory, APK metadata, permission grants, AppOps, and special-access observations. These sources can be incomplete or OEM-specific. An inspection failure cannot establish absence or denial, and no one observation such as system status, sideloading, a sensitive permission, or no launcher activity should be treated as a malware verdict. Chrome's icon may depend on a framework-owned resource and must remain unavailable evidence rather than a missing-icon finding.

Broad APK retrieval for every installed package is too costly and creates unnecessary transfer, storage, and processing exposure. The scan must remain responsive and cancellable, stay bound to the selected device/profile session, and report incomplete coverage.

## Decision

Implement an independent deterministic engine in `sairtrace-core` with five explicit stages: typed evidence collection, normalization, versioned rule evaluation, neutral contextual assessment, and deterministic finding generation. Evidence retains source, collection state, reliability, freshness, and observation time. Concern level, evidence confidence, and inspection coverage are separate values. The engine uses concern categories, never malware percentages or an unvalidated numeric risk score.

Rules require direct, sufficiently reliable evidence and meaningful combinations. The current versioned identifiers are documented in [DETECTION](../DETECTION.md). Confirmed blank labels, confirmed missing/transparent icons, permissions, source, install history, launcher state, and application kind are considered only as specified by those rules. No launcher activity, sideloading, a sensitive permission, system designation, descriptive certificate fields, unavailable metadata, parser failure, or unsupported format alone generates a maliciousness finding. Framework-owned Chrome icon resources are not treated as confirmed missing resources.

The engine exposes Quick, Smart, and Deep strategies. Smart is the default. Its bounded metadata slots split between permission/access triage and a rotating inventory sample independent of permission results; both prioritize third-party packages. The APK path uses the existing bounded file-backed extractor and cache, and never enumerates/transfers every APK. Strategies use explicit sequential attempt/time/transfer/staging budgets and concurrency one. The current quotas are in [DETECTION](../DETECTION.md). Progress reports actual operations and bytes; skipped, failed, partial, insufficient-evidence, and `NotInspected` applications remain distinct and visible. Cache reuse follows the existing session/profile/package/version/update-time key; scan findings themselves are not cached.

The scan accepts an expected device ID and session revision, validates them before inventory collection, checks every result's binding, and holds a selection lease that prevents reselection while it runs. Cancellation stops further scheduling and returns only still-valid partial results. A session/profile change invalidates the report. The UI exposes explanations in Simple Mode and rule IDs, evidence, provenance, confidence, limitations, and coverage in Advanced Mode. All operations are read-only.

## Alternatives considered

- **Single numeric risk score/probability:** rejected because no validated dataset or calibration exists and a score would conceal uncertainty.
- **Treat missing output as negative evidence:** rejected because ADB visibility, Android version, profile scope, OEM formatting, and extraction failures can all produce unavailable observations.
- **Download every installed APK for every scan:** rejected due to bandwidth, time, storage, and privacy cost. Selective, cached, budgeted inspection is used.
- **Run all probes concurrently:** rejected because the device adapter serializes access and unbounded parallel ADB work would increase resource contention without a demonstrated benefit. Current concurrency is one.
- **Cache completed scan findings:** deferred; mutable grants and special access can change independently of the package-version cache key. Only the existing metadata cache is reused.

## Consequences and limitations

The result is an explainable rule-based review aid, not antivirus or validated malware detection. Rules can miss threats and may produce legitimate review suggestions. There is no measured detection accuracy or false-positive rate. Android and OEM data availability is limited, and Android profile visibility remains device-dependent. A completed scan may leave many applications uninspected; completion is not complete coverage or proof of safety. One sequential scan can take minutes under its stated deadline.

Tests include ordinary third-party and system app controls, synthetic combinations, blank/missing evidence, extraction failure, unsupported data, conflicts, VPN-setting ambiguity, stale session, cancellation, and budget enforcement. Phase 6B adds a sanitized data-driven scenario table and a separate source-only Android fixture project. The Android project has not been built or installed; no device APK fixture is a real-device result. A dedicated aggregate-only verifier can run Quick/Smart/Deep against exactly one authorized Galaxy A71 USB session and API 33. Actual measurements and owner UI acceptance remain pending until recorded in [TESTING](../TESTING.md). No device state is changed.

## References

- [Detection design and current rules](../DETECTION.md)
- [Architecture and trust boundaries](../ARCHITECTURE.md)
- [Threat model](../THREAT_MODEL.md)
- [Requirements](../REQUIREMENTS.md)
- [Verification evidence](../TESTING.md)
