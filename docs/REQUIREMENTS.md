# Requirements

Priority: M = initial core release must satisfy; S = planned improvement; L = later/optional. Requirements are proposed baseline pending review. Phase gates are in ROADMAP.md. Capability-dependent requirements must show unsupported/unknown states rather than fabricate results.

| ID | Priority | Requirement and acceptance criterion |
| --- | --- | --- |
| DEV-01 | M | Detect ADB availability/version and authorized, unauthorized, offline and multiple devices; show actionable connection guidance. |
| DEV-02 | M | Explicit selection of device/session and Android user; no implicit fallback. Bind operations to the selected serial and current ADB transport ID where available; disconnect/session changes invalidate selection. |
| DEV-03 | M | USB onboarding explains debugging authorization and how to revoke access; never bypass authorization. Phase 2 must fail closed when the ADB response lacks a stable transport ID. |
| DEV-04 | S | Wireless ADB using explicit pairing/connection only; no network sweep or legacy insecure enablement. |
| INV-01 | M | List packages visible to ADB for the supported user, including no-launcher and disabled packages where observable; identify partial inventory. |
| INV-02 | M | Search/filter by package ID, install type and launcher state; label and finding search are added only with their later authorized data sources. Distinguish missing metadata from blank values. |
| INV-03 | M | Detail view: package/version, user, system status, enabled state, install source/timestamps and permissions when available; preserve provenance. |
| APK-01 | M | Read installed APK paths where permitted; inspect base and split manifest/resource metadata, localized labels, icon state/resources and extracted signing-certificate fields; never execute APK. Certificate extraction alone must not be presented as signature verification or trust. |
| APK-02 | S | Local APK file analysis; SHA-256 and verified signer information; bounded archive parsing. |
| PER-01 | M | Distinguish declared permissions, actual grants, AppOps modes and enabled special access. Represent unavailable, unsupported and unknown states separately; missing information is never treated as denied. |
| DET-01 | M | Deterministic, versioned rules use evidence with provenance, reliability, freshness, and collection state; concern, evidence confidence and coverage remain separate; blank icon/name, no launcher, sideloading, system status, or a sensitive permission alone never yields a malware verdict. |
| DET-02 | M | Quick, Smart and Deep scans use explicit attempt/time/transfer/staging budgets, report skipped/failed/partial/uninspected coverage, support cancellation and progressive results, and invalidate device/profile-stale findings. Incomplete or cancelled scans never appear clean. |
| TRACE-01 | M | User-initiated, bounded session can correlate observable foreground/window/log evidence with an incident marker; report alternatives and limitations. |
| TRACE-02 | M | Monitor is stopped on disconnect, timeout or user request; no background surveillance or private-content logging by default. |
| REM-01 | M | Preview exact device/user/package/action and side effects, require fresh explicit consent, protection checks and verification. |
| REM-02 | M | Force stop, disable, re-enable and uninstall supported eligible third-party packages; unsupported actions blocked. |
| REM-03 | M | Protected, ambiguous, policy-managed and unknown-protection packages blocked from mutation; no system debloat escape hatch. |
| REC-01 | M | Record before/after state and uncertainty in local action history; re-enable supported disabled apps; never promise uninstall recovery. |
| UX-01 | M | Simple/Advanced views share same policy; keyboard navigation, focus, accessible labels, responsive layout and non-color-only status. |
| UX-02 | M | Progress, cancel, error, empty, partial, offline and reconnect states; no invented scan statistics. |
| UX-03 | M | Device-operation errors expose safe structured diagnostics (code, operation, stage, retry guidance and partial-result status); Advanced Mode shows validated technical details and sanitized copy, while Simple Mode uses plain language. Connectivity recovery is suggested only for connectivity-related errors. |
| UX-04 | M | Supported theme, information mode and default scan strategy preferences persist locally; device and scan results remain transient, session-bound and unpersisted. |
| UX-05 | M | Scan progress and findings remain responsive with bounded rendering. Smart Scan remains the default and all modes use the same read-only engine and enforced resource limits. |
| DATA-01 | M | Local storage only by default; clear history/cache; opt-in redacted diagnostic export; no private APK or raw log persistence by default. |
| NET-01 | L | Optional reputation lookups with explicit consent, disclosed destination and minimal payload; offline remains usable. |
| REL-01 | M | Installable Windows build with documented prerequisites, tested onboarding and legal tool distribution path. |
| REL-02 | S | Signed update artifacts and user-controlled updates; no silent installation. |

Phase 3 implements the package/version/user/system/enabled/installer/timestamp and launcher-visibility subset of INV-01 through INV-03. Package labels/icons, permissions, findings and threat scoring are not collected in Phase 3; their absence is not reported as a negative finding. Inventory results cover what Android's package manager exposes for the selected profile through ADB and disclose visibility limitations.

Phase 4 implements the APK-01 metadata subset for one explicitly selected inventory package: bounded read-only base/needed-language-split transfer, localized label states, supported raster/adaptive/vector icon rendering, manifest fields and descriptive signer certificate extraction. ADB bytes stream into a private short-lived staged APK file for file-backed AAPT2, ZIP and signer analysis; the application does not buffer a full APK or retain it after analysis. The local cache is bounded and session/profile/package/version/update-time scoped. The user must provide official SDK Build-Tools containing AAPT2. Signature validity/trust, local APK-file analysis, permissions, threat scoring and mutations remain outside Phase 4. Unavailable or unsupported AAPT2/resource output stays explicit, and the package ID remains the display fallback.

Phase 5 implements the PER-01 inspection subset as an on-demand, read-only report for one inventory package and one explicitly selected Android profile. The independent Rust core represents requested permissions, explicit package/profile grants, AppOps modes, and selected-profile or device-wide special-access observations with source/scope evidence. Android output that is missing, malformed, unsupported, inaccessible, or ambiguous is not converted to denial. The initial probes cover overlay, usage, and install-source AppOps; enabled accessibility services; active device administrators; notification listeners; always-on VPN configuration; and the device-idle exemption lists. AppOps are never changed. These observations do not produce threat scores or malicious-app classifications.

Phase 6 implements the detection-engine subset of DET-01/02 on `feature/phase-6-threat-detection`. `sairtrace-core` collects through typed service ports, normalizes source facts, evaluates stable `.../v1` rules, attaches neutral context, and emits deterministic findings. Current rule IDs are `SAIRTRACE-COMB-001/v1` through `SAIRTRACE-COMB-003/v1` and `SAIRTRACE-SRC-001/v1`; their exact evidence criteria and classification precedence are in [DETECTION](DETECTION.md). Simple Mode explains indicators; Advanced Mode shows identifiers and evidence provenance. The three strategies use fixed bounded attempt, time, aggregate transfer and staging quotas; Smart is the recommended default. Stale session/profile results are discarded, and no clean/safe claim is inferred from uninspected applications. This does not validate malware-detection accuracy. Phase 6 implementation was authorized separately and remains unmerged and unapproved.

Phase 6A is an explicitly authorized stabilization, diagnostics, and UX redesign subphase on the same feature branch (2026-12-06). It addresses the Smart Scan IPC failure with a command-scoped progress channel and allow-only command capability; adds validated operation/stage/resource diagnostics; and improves actual Simple/Advanced workflows, overview, settings, preferences, and responsive design. Implementation and local checks are complete; owner visual/manual scan acceptance remains pending. This does not approve or merge Phase 6, nor authorize Phase 7.

## Nonfunctional requirements

- No administrative desktop rights for normal use where OS drivers permit; no root on Android.
- All external processes have timeouts, bounded output, cancellation and cleanup. Large inventories must not block UI. Establish numeric performance budgets in Phase 2 using measured fixtures; no invented benchmarks.
- Use validated typed IPC, local-only content, least privilege, schema migrations and recoverable database failures. No arbitrary process execution.
- Deterministic tests use fixtures clearly labeled as synthetic. Compatibility and detection quality are measured, not assumed.
- Sensitive data never leaves the device/computer without informed opt-in. Proposed default: keep minimal structured history locally until user deletion; retention limits to be reviewed before Phase 9.
