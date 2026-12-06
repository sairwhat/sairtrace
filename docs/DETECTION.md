# Detection engine

Phase 6 implementation and the authorized 6B stabilization/redesign are on `feature/phase-6-threat-detection`; owner acceptance and merge remain pending. The engine implements deterministic review indicators in `sairtrace-core`. It does not assign malware probabilities, calculate a numeric risk score, or claim malware-detection accuracy. It does not send device data over a network and does not change device state.

## Evidence pipeline

The scan pipeline has separate stages:

1. **Collection** reads a selected profile's package inventory, then a bounded subset of per-package permission and APK metadata. The ADB adapter reports section outcomes without exposing raw command output.
2. **Normalization** converts package-manager, APK-resource, permission, AppOps, and special-access observations into bounded evidence facts. Each fact carries source, collection state, reliability, freshness, and host observation time.
3. **Rule evaluation** applies stable, versioned identifiers to facts that meet explicit evidence requirements.
4. **Contextual assessment** attaches neutral application-kind, launcher, source, and install-time context. Context is not treated as proof of trust or threat.
5. **Finding generation** returns sorted, deterministic findings with supporting facts, concern level, and evidence confidence.

Direct observations are kept distinct from inferred concerns. A parser failure, unavailable tool, unsupported response, skipped inspection, stale session, or unknown value cannot establish that an icon is absent or that a permission is denied. A framework-owned icon warning such as Chrome's is not a missing-icon observation. A configured always-on VPN is not treated as proof that its tunnel is active. Special services and administrators count as package-scoped active only when the reported component belongs to that package.

## Rules in this implementation

| Rule ID | Evidence required | Concern and interpretation |
| --- | --- | --- |
| `SAIRTRACE-IDENTITY-001/v1` | Successful APK resource inspection directly confirms a blank/whitespace-only label or missing/fully transparent icon | Review suggested; records incomplete identity metadata as a confirmed observation. It is not a concealment or malware verdict by itself; legitimate background/system packages can lack a user-facing icon. |
| `SAIRTRACE-COMB-001/v1` | Confirmed blank/whitespace-only label, confirmed missing/fully transparent icon, and at least one package-scoped enabled special access | Review suggested; inferred combination, not a malware verdict |
| `SAIRTRACE-COMB-002/v1` | A requested sensitive permission explicitly reported granted, plus enabled overlay access and an enabled accessibility service for the package | Elevated concern; these capabilities can be legitimate and must be checked against the app's purpose |
| `SAIRTRACE-COMB-003/v1` | The confirmed blank-label/icon pair plus package-scoped enabled accessibility and device-administrator components | High concern; prompt manual review, not a malware verdict |
| `SAIRTRACE-SRC-001/v1` | Explicit `com.android.shell` installer, a valid first-install timestamp within the recent-install window, a granted sensitive permission, and an enabled package-scoped special access | Review suggested; ADB development and administrator setup can create this pattern |

The recent-install comparison uses a 28-day window with up to two calendar days of margin for device/host timezone differences. Invalid or unavailable timestamps do not match the rule. The sensitive permission set is an explicit list in core code. Installer identity, recency, sideloading/unknown source, system status, certificate descriptions, sensitive permission requests, and absent launcher activities are context or observations only; none independently produces a malware verdict. A directly confirmed blank label or missing/transparent icon can produce the low-level `SAIRTRACE-IDENTITY-001/v1` review observation, which says the state may be legitimate and needs context. Extraction failures, missing tool output, framework-owned icon references (including Chrome's known case), unsupported formats, limits, and unavailable values never satisfy that rule.

The normalizer only confirms a missing/transparent icon when metadata extraction succeeded for that resource and no icon-specific extraction warning explains the value. An unavailable icon, an unsupported format, an output/resource limit, or an extraction failure stays distinct and never satisfies a concealment rule. APK signing-certificate fields remain descriptive and do not establish cryptographic validity or trust.

## Classifications and coverage

Concern and evidence confidence are independent. Coverage is reported at scan level and by application section; confidence describes the cited observations, not confidence that an app is malicious.

| Classification | Criteria |
| --- | --- |
| **High concern** | At least one high-concern rule matched |
| **Elevated concern** | No high rule matched and at least one elevated rule matched |
| **Review suggested** | No higher concern matched and at least one review rule matched |
| **No concerning findings** | No rule matched and this application's metadata and permission sections are both complete |
| **Insufficient evidence** | No rule matched, at least one detail inspection was attempted, and a required section is partial, failed, unavailable, unsupported, stale, or cancelled |
| **Not inspected** | Both per-application permission and APK detail sections were skipped by strategy/resource scheduling |

When a rule matches against partial but direct evidence, the finding is retained with that section's provenance and a separate coverage status. A scan marked partial or cancelled never becomes a clean result. `No concerning findings` means only that configured rules did not match the collected evidence; it does not establish safety. Skipped, failed, partial, insufficient-evidence, and not-inspected counts remain visible. Per-app `Not inspected` avoids describing scheduler skips as failed analysis or conflating them with attempted but incomplete evidence.

## Scan strategies and resource budgets

Smart Scan is the default. Every strategy first collects lightweight, profile-scoped package-manager inventory: package ID, type, installer/timestamps, enabled state, launcher visibility, and version information where available, without APK transfer. The batched package-manager response does not resolve localized labels or provide icon pixels; those require APK resource inspection. APK inspection is selective and never downloads all installed APKs.

Smart Scan splits its existing four metadata attempts across two lanes: up to two slots prioritize direct permission/access combinations, and up to two slots inspect a rotating package sample independent of permission results. Both lanes prioritize third-party applications, then updated-system, system, and unknown types; candidates rotate across scans. A package may qualify for both lanes, but it is inspected once. Unused lane capacity flows to the other lane. Deep uses the same policy across its existing 12 attempts (up to six triage and six sample); Quick remains inventory-only. The permission lane prioritizes sensitive grants combined with overlay/accessibility or multiple active special-access states. This improves identity coverage without increasing budgets or lowering finding criteria. A scan still inspects only a small fraction of a 475-package inventory; rotation is a sampling aid and does not guarantee exhaustive coverage.

Smart permission inspection prioritizes third-party and updated-system rows, with shell-installed/recent-install context ordered earlier; Deep can inspect all installed types. Special-access observations are included for each selected package. These are scheduling choices, not risk scores or findings. Cached APK metadata is reused under the existing session/profile/package/version/update-time key; completed scan findings themselves are not cached. Inventory and permission probes remain read-only.

| Strategy | Permission attempts | APK metadata attempts | Aggregate APK transfer | Peak staged APK | Collection deadline | Concurrent operations |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Quick | 0 | 0 | 0 B | 0 B | 1 minute | 1 |
| Smart (default) | 12 | 4 | 256 MiB | 256 MiB | 6 minutes | 1 |
| Deep | 48 | 12 | 768 MiB | 256 MiB | 15 minutes | 1 |

These are scan-wide limits. The ADB/APK service also retains its independent per-file, per-request, parser, and timeout bounds. Transfer bytes include bytes observed before a failed bounded read; the reader reserves its one-byte over-limit sentinel inside the remaining scan allowance. The core rejects a metadata source result that reports transfer or staging above the allowance. Operations are scheduled sequentially because the device service serializes access. Metadata reads reuse the bounded file-backed APK cache and do not download every installed package during routine scans.

Progress includes phase, attempted count, current package, and observed APK bytes. The React client subscribes using the Tauri command's typed `Channel` parameter, so progress delivery is scoped to the authorized scan command and does not require global event-listening privileges. Cancellation stops scheduling and returns only session-bound partial results. The scan holds a selection lease so refresh/selection cannot retarget it; each ADB probe also checks the selected serial and transport ID. The command carries the expected device ID and session revision, which are verified before inventory reads. A result from a changed device/profile session is discarded. A completed scan can still have substantial uninspected coverage.

## Presentation

Simple Mode explains why a finding warrants review in ordinary language and says it is not a malware verdict. Advanced Mode exposes the rule ID, supporting observations, neutral context, source, reliability, freshness, collection state, observation time, evidence confidence, and section errors/coverage. Package IDs remain visible when metadata cannot be resolved. Per-section failures retain typed diagnostics so a permission failure does not hide successful metadata and vice versa. The compact package table has a separate detail pane; Simple Mode reduces technical fields while Advanced Mode retains diagnostics and detailed evidence. Neither view offers mutation or remediation actions in Phase 6.

At the Tauri boundary, failures include an allowlisted error code, exact operation and stage, retry advice, partial-result availability, and safe observed/limit byte counts where collected. The UI validates these fields and renders safe descriptions. It never includes raw ADB output or device serials in copied diagnostics. IPC capability rejection is labeled separately from device errors. Scan elapsed time and bytes come from the live operation; UI does not invent memory measurements.

## Limitations and evaluation

Rules identify observations or combinations that may warrant review; they do not establish intent, malware family, or causal behavior. Android/OEM output, user-profile visibility, shared UID AppOps, inaccessible services, APK resource extraction, and device policy can limit evidence. Sanitized core fixtures cover normal and legitimate background apps, isolated indicators, concerning combinations, failed/unsupported resources, incomplete permissions, conflicting observations, and scheduler skips. A separate harmless Android project defines APK-level resource and manifest variants. It has not been built or installed because this host lacks an Android platform SDK and Gradle executable; no fixture APK was installed on the personal Galaxy A71. There is no validated detection-accuracy dataset or false-positive rate. See [TESTING](TESTING.md), [COMPATIBILITY](COMPATIBILITY.md), [ARCHITECTURE](ARCHITECTURE.md), [fixture README](../fixtures/android-detection-lab/README.md), and [ADR 0014](adr/0014-phase-six-threat-detection.md).

Live activity tracing is a separate future phase and requires its own approval, privacy review, controlled fixtures, bounded session policy, and explicit stop behavior. Permission/AppOps modifications, disabling, quarantine, uninstallation, and automatic remediation remain out of scope.

## Phase 6C presentation and evidence-collection review

The Phase 6C frontend rebuild changes presentation and the isolated synthetic browser preview; it does not change rule criteria, evidence normalization, scan strategy quotas, or coverage semantics. The preview's synthetic cases are never emitted by the production scan source. Native scan and detection behavior remain governed by the typed ADB-backed collector described above.

The [Phase 6C evidence-collection feasibility study](PHASE-6C-EVIDENCE-ARCHITECTURE.md) reports the owner's latest Smart Scan summary alongside previously recorded direct service measurements. These measurements show bounded but low detail coverage for a 475-package inventory; zero findings is not evidence of detection effectiveness. The document evaluates ADB-only optimization, selective remote reads, an optional Android companion, and a hybrid. Its optional hybrid recommendation is proposed for owner review only; no new collector, permission, companion, or architecture replacement has been implemented. The benign APK fixture build/validation prerequisites and objective checks are in the [fixture plan](../fixtures/android-detection-lab/README.md).

## Phase 6D bounded metadata scheduling

For each selected metadata candidate, the adapter estimates the byte size of the base APK and at most one requested-language split with a fixed, read-only `stat` operation before opening the APK stream. The core divides the pre-existing aggregate byte allowance evenly across that scan's selected metadata candidates. A candidate larger than its reserved share is deferred before archive transfer. The share is not redistributed to candidates that hit a metadata cache or are themselves deferred. This prevents an early large candidate from consuming all later candidates' budget, at the cost of potentially unused transfer allowance and reduced metadata coverage in scans whose selected candidates are all large.

The estimate is a preflight, not a guarantee: the package may update between `stat` and transfer. The actual operation remains streamed and is constrained by the remaining aggregate allowance, the candidate share, per-APK output and staging limits, cancellation and session checks. Estimate failure is explicitly a failed metadata section; a budget deferral is explicitly skipped. Neither state is evidence that a resource is absent. Advanced Mode reports size-estimate attempts and the number of candidates deferred by the transfer budget. No transfer cap or detection threshold was raised or lowered for this change.
