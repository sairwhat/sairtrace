# ADR 0018: Phase 6C evidence-collection feasibility and proposed direction

Status: Proposed recommendation for owner review. The current ADB-only architecture remains authoritative; this ADR does not authorize a companion, new protocol, selective remote APK-read implementation, or architecture replacement.

## Context

The owner-reported latest Smart Scan summary covers 475 packages, 12 permission reports, 3 APK metadata attempts, 256 MiB transferred, 15 applications with insufficient evidence, 460 without successful detail inspection, zero findings, and 28.4 seconds. Previously recorded direct core/ADB runs reached a similar 256 MiB Smart budget with most applications not inspected; Deep reached hundreds of MiB while retaining substantial gaps. These numbers describe evidence coverage and transfer, not detection accuracy. Full source, owner-vs-service provenance, field byte requirements, constraints, and links are in [the feasibility report](../PHASE-6C-EVIDENCE-ARCHITECTURE.md).

## Alternatives

1. **Optimized ADB-only:** retain present commands, batching, bounded caches, lazy inspection, transfer limits and fallback compatibility. Demonstrated and lowest implementation/distribution risk, but APK identity resources still cost transfer.
2. **Selective remote APK reads:** use bounded ZIP tail/central-directory and selected entry reads. Could save bytes for some fields, but has no universal shell range API, remains unimplemented, and adds ZIP64/offset/split/signature/parser compatibility and security complexity.
3. **Optional rootless Android companion:** use PackageManager for current labels, icons and package metadata without shipping full archives. Android package visibility, work-profile boundaries, installer/signing/update ownership, developer-verification rules and special-access API restrictions limit its reach.
4. **Hybrid:** optionally use a companion for common package metadata and retain ADB for explicit device selection, profile enumeration, supported AppOps/special-access reads, diagnostics and fallback. Offers the strongest plausible coverage improvement but has source-conflict, stale-session, protocol and distribution costs.

## Proposed direction

For further investigation, prefer an optional hybrid with an explicit ADB-only fallback. First request separate owner authorization for a non-installing protocol/API design and isolated-emulator prototype. Do not change the current architecture or install a helper until the owner has approved the companion scope, package visibility path, profile model, local protocol, signing/update ownership and distribution plan. Do not request private-data, accessibility, device-admin, usage-history, VPN, network, telemetry, or remediation permissions. Do not assume a companion can observe other packages' AppOps, notification access, install-source access, usage access or VPN state.

## Consequences and limitations

- The desktop product continues to use read-only typed ADB operations and existing bounds.
- A companion could reduce APK transfer for common metadata, but this is an unmeasured hypothesis; no performance gain or complete coverage is claimed.
- `QUERY_ALL_PACKAGES` may be necessary for broad inventory and is subject to distribution review; narrow `<queries>` declarations provide less coverage.
- Profile separation and source provenance remain mandatory. A companion result cannot overwrite a conflicting ADB observation without preserving both sources and uncertainty.
- Selective APK reads may be explored as a narrow experiment, but a partial signing block cannot establish whole-file signature validity and no remote shell escape hatch is permitted.
- Android developer-verification requirements and direct-distribution rules can change; recheck official policy before any release.

## Phase 6D evidence update

The direct-service Galaxy A71 observation and the four-option recommendation were updated in [the feasibility report](../PHASE-6C-EVIDENCE-ARCHITECTURE.md). The ADB path now performs bounded APK-size preflight for selected scan candidates and enforces a fixed share of the existing aggregate budget per candidate. This improves fairness but does not resolve low coverage on large APK sets. The optional hybrid recommendation remains proposed; no companion, selective remote reader, new permission, or architecture replacement is approved by this ADR.

## Approval boundary

This is a recommendation only. Phase 6C authorizes the feasibility study, not a new Android application, companion installation, helper protocol, remote-range APK collector, or architecture replacement. Phase 6 remains unapproved and unmerged; Phase 7 is unauthorized.
