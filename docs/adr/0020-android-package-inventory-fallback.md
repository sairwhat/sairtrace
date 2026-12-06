# ADR 0020: Android package inventory fallback and failure reconciliation

- Status: Implemented under the owner's authorized Phase 6D compatibility stabilization; proposed for owner review. Phase 6 remains unapproved and unmerged.
- Date: 2026-12-06
- Related: [ADR 0009](0009-adb-provisioning-and-session-binding.md), [ADR 0010](0010-phase-three-application-inventory.md), [ADR 0014](0014-phase-six-threat-detection.md)

## Context

On the owner-authorized Huawei JEF-NX9 running Android 10/API 29, the regular typed inventory command `pm list packages -U -i --show-versioncode --user 0` exited nonzero inside PackageManager while resolving an orphan installer reference. The ADB device remained authorized and ready. The original wrapper treated the failed inventory request as proof that the selected device had disappeared and cleared selection. The base package-list command and optional `dumpsys package` and launcher queries succeeded. Huawei package IDs also include legitimate mixed-case identifiers, which must remain unchanged for exact joins.

The observed failure requires compatibility handling for optional installer attribution, plus a distinction between an ordinary operation failure and confirmed loss or change of the selected transport.

## Decision

1. Keep the existing `-i` package-list form as the preferred typed operation.
2. Retry once without `-i` only when bounded output is classified as a PackageManager exception or unsupported command, after checking that the exact selected serial and transport session are still current. Keep `-U`, `--show-versioncode`, the validated numeric user, current timeout and byte bounds.
3. On fallback success, preserve package IDs, UIDs and version codes; represent installer attribution as `Unavailable`; mark inventory partial; and retain only a bounded, sanitized diagnostic. Cache this optional-command limitation only for the current backend device ID and connection revision.
4. Do not fallback for malformed data, arbitrary nonzero exits, output caps, timeout, cancellation or changed session. Do not reuse partial rows from the failing command as a complete inventory.
5. Treat package IDs as case-sensitive opaque identifiers for output and joins. A listed package with no exact detail row has unknown detail; do not lowercase identifiers to force a match.
6. Keep optional dump and launcher sections independent from the essential package list. A failed optional query produces section-scoped unavailable/partial data and a diagnostic while preserving successful sections.
7. Preserve selection after an ordinary command/parser failure unless a fresh check pinned to the selected device proves the device is absent, unauthorized, offline/not ready, unsupported, lacks required session identity, or has a changed transport revision. Cancellation, timeout, profile unavailability and unrelated host failures do not prove session loss. Never select another device as a fallback.
8. Surface failure category, operation, stage, safe byte/limit measurements and sanitized technical detail in Advanced Mode; simple recovery guidance must match the actual failure.

## Alternatives considered

- **Always omit `-i`:** rejected because supported devices can provide installer evidence and Android 13 already succeeds with the preferred command.
- **Retry every failed command:** rejected because it could hide transport, timeout, output-limit, malformed-response or cancellation failures and could return data from a changed session.
- **Increase output/parser bounds or accept partial rows:** rejected because neither caused the observed installer exception and either could weaken resource protections or misrepresent a partial package list.
- **Clear selection on every operation error:** rejected because ordinary PackageManager failures do not establish a transport change.
- **Normalize package IDs to lowercase:** rejected because Android/OEM identifiers may contain case and joins must preserve exact identity.

## Consequences

On platforms with a broken optional installer query, inventory still returns useful package identity/version information while clearly reporting partial installer coverage. The failing attempt and fallback add a bounded round trip once per connection revision. New transport sessions retry capability detection. Ordinary operation failures may perform a separate bounded pinned validation call before retaining selection. The retry does not broaden shell access or device permissions. Existing process, command, output, parser, timeout, cancellation and session-binding safety limits remain in force.

Android-version-specific handling is capability-based and error-triggered, not a Huawei model special case. The evidence is limited to the measured Huawei Android 10/API 29 device and the existing Samsung Android 13 reference smoke; it does not establish broader Android/OEM compatibility.

## Verification

See [TESTING.md](../TESTING.md#phase-6d-android-10--huawei-compatibility-verification-2026-12-06) and [COMPATIBILITY.md](../COMPATIBILITY.md). Sanitized regression tests cover the PackageManager exception, fallback, case preservation, session-scoped cache, session loss before retry, ordinary failures and partial optional sections. The owner-operated native UI flow is pending at the time of this ADR.

## Approval

This ADR records an implementation under the explicitly authorized Phase 6D stabilization scope. It does not record Phase 6 acceptance or authorize merge or Phase 7. Owner review: pending.
