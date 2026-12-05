# ADR 0013: Phase 5 ADB output reliability

- Status: Implemented in `25ae0a8` on `feature/phase-5-permission-analysis`; Phase 5 owner acceptance pending (2026-12-05).
- Context: During manual Phase 5 acceptance, Chrome displayed an ADB response-limit error and a system application displayed an unexpected-response-format error. Permission inspection combines separate Android/OEM text probes, and losing one response must not discard successful independent evidence or turn missing data into a denial.
- Scope: Stabilize existing read-only Phase 5 permission/AppOps probes; audit shared inventory and APK metadata bounds; preserve device/profile/session binding, cancellation, bounded child processes, and untrusted-output validation. No device mutation or threat classification.

## Decision

- Keep each ADB operation's existing explicit byte/time bounds except the selected-package `dumpsys package` permission probe. Raise that one fixed cap from 2 MiB to 4 MiB because the authorized Galaxy A71 / Android 13 returned a legitimate 2,413,992-byte Google Play services response. The response was about 15% above the old bound. Do not infer from this one sample that every OEM package dump fits; a response over 4 MiB is stopped and marked unavailable.
- Parse package dump headings case-insensitively and accept the bracketed and braced package header forms observed in Android/OEM output. Missing expected structural sections are classified as unsupported format, not confirmed absence.
- Parse AppOps rows by operation and explicit scope. Keep distinct package and UID observations. When a repeated operation in the same scope has conflicting modes, mark that operation unknown and retain unrelated rows. Count malformed and ambiguous rows without exposing raw output. An isolated malformed row does not invalidate valid rows; a response with no valid rows and malformed content remains malformed.
- Treat missing runtime-permission sections as unavailable for runtime grant conclusions while keeping parsed request/install data. Never infer denial from missing, truncated, unsupported, malformed, or inaccessible output.
- Isolate independent probes. A byte-limit, parsed-row-limit, timeout, unsupported command/format, malformed response, or unavailable command affects only that section when the selected session remains valid. Return other successful sections in a partial report.
- Add safe per-probe diagnostics for Advanced Mode: fixed operation name, typed outcome, complete response size where known, configured cap, and malformed/ambiguous row counts. On a byte-limit failure, the process is stopped and partial bytes are discarded; size is reported as unknown rather than fabricated. No raw device text, serial, transport ID, UID, or package dump is logged or added to diagnostic DTOs.
- Preserve fixed typed ADB operations and argument validation. No arbitrary shell or user-controlled ADB arguments are introduced.

## Compatibility evidence

On 2026-12-05, a bounded read-only sweep used the typed Rust permission service against six selected packages on the authorized Galaxy A71 / Android 13 / API 33: Chrome, Google Play services (large package dump), Calendar, Android Settings, the core Android package, and Samsung Wallpaper services. The temporary smoke harness selected the currently authorized USB session and was removed after use. Raw command output and device identifiers were not retained.

- The former 2 MiB package cap rejected the measured 2,413,992-byte Google Play services response. With the new 4 MiB cap, all six package permission dumps completed under the bound.
- Chrome's current package dump measured 171,276 bytes and AppOps 1,505 bytes, both under their limits. The exact Chrome output-limit report therefore was not reproduced on this build/current device state; the same limit failure class was reproduced against the large Google Play services dump under the previous cap.
- Android 13 AppOps output for Chrome, the core Android package, and Google Play services repeated selected operation names with conflicting modes in UID scope. The pre-stabilization parser rejected the complete AppOps response. The updated parser retained unrelated rows and returned the conflicting rows as unknown.
- Six of six selected reports returned; all six had package-permission and AppOps observations available. Three had conflicting AppOps rows (3, 1, and 1 respectively); Google Play services additionally lacked the expected runtime-permission section. These remain partial/unknown findings. The other three reports also remained partial because some permission/special-access states were not observable; they were not considered complete merely because parsing succeeded.
- The exact “unexpected response format” UI error was traced to AppOps parser rejection of conflicting duplicate rows in the system-package case. The selected system package dump itself parsed successfully. Other Android/OEM dump formats remain possible and bounded.

## Audited bounds and limitations

- Inventory: package-manager listing cap 4 MiB; batched all-package dump cap 16 MiB; launcher query cap 2 MiB; up to 4,096 parsed packages. The measured A71 inventory dump was 10,133,421 bytes for 475 packages (about 60% of the dump cap). If an optional inventory probe exceeds a bound or fails parsing, inventory currently keeps the package listing but collapses the reason into a generic details/launcher unavailable issue. Typed distinction between those inventory failure causes remains technical debt; the bound is not raised without representative evidence.
- APK metadata: existing bounds remain 64 MiB per APK, at most 16 APK paths / 128 MiB aggregate transfer, 10,000 ZIP entries, 4 MiB central directory and signing block, 2 MiB AAPT2 badging output, 8 MiB resource output, 20-second AAPT2 child timeout, 1 MiB icon entry, and 256 KiB icon output. APKs remain untrusted, processed locally, bounded, and never executed. Larger archives/resource tables can legitimately exceed limits; no bound was raised during this pass. Existing extraction-state ambiguity and adaptive-icon limitations remain tracked in the Phase 4 record.
- Permission: selected package dump 4 MiB; AppOps and secure-setting control output 64 KiB; device-policy dump 2 MiB; device-idle dump 1 MiB; parser row caps remain fixed. Per-child deadlines are 5–15 seconds and full permission inspection is capped at 90 seconds.

## Consequences and remaining work

- Users see actionable section-specific states while independent evidence remains available. Advanced diagnostics show enough bounded metadata to identify the failing operation without leaking raw device data.
- The cap adjustment covers the measured large package only, not unbounded package dumps. The inventory optional-probe error collapse and future OEM response variants remain known reliability risks.
- The owner's reported Chrome cap error was not reproduced against current Chrome output. If it recurs on this build, capture the safe Advanced Mode operation/outcome/byte-cap details; do not collect raw output or identifiers.
- This decision changes parser interpretation only for ambiguous evidence: conflicting modes become unknown. It does not change Android state, apply permission changes, perform threat scoring, or authorize Phase 6.
- Phase 5 remains unmerged and pending owner acceptance. Stabilization implementation and verification evidence are recorded in [TESTING](../TESTING.md), [COMPATIBILITY](../COMPATIBILITY.md), and [ROADMAP](../ROADMAP.md).
