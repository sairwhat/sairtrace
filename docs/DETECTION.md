# Detection engine

Phase 6 implements deterministic review indicators in `sairtrace-core`. The engine does not assign malware probabilities, calculate a numeric risk score, or claim malware-detection accuracy. It does not send device data over a network and does not change device state.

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
| `SAIRTRACE-COMB-001/v1` | Confirmed blank/whitespace-only label, confirmed missing/fully transparent icon, and at least one package-scoped enabled special access | Review suggested; inferred combination, not a malware verdict |
| `SAIRTRACE-COMB-002/v1` | A requested sensitive permission explicitly reported granted, plus enabled overlay access and an enabled accessibility service for the package | Elevated concern; these capabilities can be legitimate and must be checked against the app's purpose |
| `SAIRTRACE-COMB-003/v1` | The confirmed blank-label/icon pair plus package-scoped enabled accessibility and device-administrator components | High concern; prompt manual review, not a malware verdict |
| `SAIRTRACE-SRC-001/v1` | Explicit `com.android.shell` installer, a valid first-install timestamp within the recent-install window, a granted sensitive permission, and an enabled package-scoped special access | Review suggested; ADB development and administrator setup can create this pattern |

The recent-install comparison uses a 28-day window with up to two calendar days of margin for device/host timezone differences. Invalid or unavailable timestamps do not match the rule. The sensitive permission set is an explicit list in core code. Installer identity, recency, sideloading/unknown source, system status, certificate descriptions, sensitive permission requests, and absent launcher activities are context or observations only; none is independently a threat finding. A blank label or missing/transparent icon alone is neutral.

The normalizer only confirms a missing/transparent icon when metadata extraction succeeded for that resource and no icon-specific extraction warning explains the value. An unavailable icon, an unsupported format, an output/resource limit, or an extraction failure stays distinct and never satisfies a concealment rule. APK signing-certificate fields remain descriptive and do not establish cryptographic validity or trust.

## Classifications and coverage

Concern and evidence confidence are independent. Coverage is reported at scan level and by application section; confidence describes the cited observations, not confidence that an app is malicious.

| Classification | Criteria |
| --- | --- |
| **High concern** | At least one high-concern rule matched |
| **Elevated concern** | No high rule matched and at least one elevated rule matched |
| **Review suggested** | No higher concern matched and at least one review rule matched |
| **No concerning findings** | No rule matched and this application's metadata and permission sections are both complete |
| **Insufficient evidence** | No rule matched and at least one required section is partial, failed, unavailable, unsupported, skipped, stale, or cancelled |

When a rule matches against partial but direct evidence, the finding is retained with that section's provenance and a separate coverage status. A scan marked partial or cancelled never becomes a clean result. `No concerning findings` means only that configured rules did not match the collected evidence; it does not establish safety. Skipped, failed, partial, and uninspected counts remain visible.

## Scan strategies and resource budgets

Smart Scan is the default. It reads inventory first, selects a bounded permission subset, then requests APK metadata only for packages with selected permission combinations. Cached APK metadata is reused under the existing session/profile/package/version/update-time key; completed scan findings themselves are not cached. The inventory and permission probes remain read-only.

| Strategy | Permission attempts | APK metadata attempts | Aggregate APK transfer | Peak staged APK | Collection deadline | Concurrent operations |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Quick | 0 | 0 | 0 B | 0 B | 1 minute | 1 |
| Smart (default) | 12 | 4 | 256 MiB | 256 MiB | 6 minutes | 1 |
| Deep | 48 | 12 | 768 MiB | 256 MiB | 15 minutes | 1 |

These are scan-wide limits. The ADB/APK service also retains its independent per-file, per-request, parser, and timeout bounds. Transfer bytes include bytes observed before a failed bounded read; the reader reserves its one-byte over-limit sentinel inside the remaining scan allowance. The core rejects a metadata source result that reports transfer or staging above the allowance. Operations are scheduled sequentially because the device service serializes access. Metadata reads reuse the bounded file-backed APK cache and do not download every installed package during routine scans.

Progress includes phase, attempted count, current package, and observed APK bytes. The React client subscribes using the Tauri command's typed `Channel` parameter, so progress delivery is scoped to the authorized scan command and does not require global event-listening privileges. Cancellation stops scheduling and returns only session-bound partial results. The scan holds a selection lease so refresh/selection cannot retarget it; each ADB probe also checks the selected serial and transport ID. The command carries the expected device ID and session revision, which are verified before inventory reads. A result from a changed device/profile session is discarded. A completed scan can still have substantial uninspected coverage.

## Presentation

Simple Mode explains why a finding warrants review in ordinary language and says it is not a malware verdict. Advanced Mode exposes the rule ID, supporting observations, neutral context, source, reliability, freshness, collection state, observation time, evidence confidence, and section errors/coverage. Package names remain visible when metadata cannot be resolved. Per-section failures retain typed diagnostics so a permission failure does not hide successful metadata and vice versa. Neither view offers mutation or remediation actions in Phase 6.

At the Tauri boundary, failures include an allowlisted error code, exact operation and stage, retry advice, partial-result availability, and safe observed/limit byte counts where collected. The UI validates these fields and renders safe descriptions. It never includes raw ADB output or device serials in copied diagnostics. IPC capability rejection is labeled separately from device errors. Scan elapsed time and bytes come from the live operation; UI does not invent memory measurements.

## Limitations and evaluation

Rules identify combinations that may warrant review; they do not establish intent, malware family, or causal behavior. Android/OEM output, user-profile visibility, shared UID AppOps, inaccessible services, APK resource extraction, and device policy can limit evidence. The rule set has regression and benign-control tests, but there is no validated detection-accuracy dataset or false-positive rate. See [TESTING](TESTING.md), [COMPATIBILITY](COMPATIBILITY.md), [ARCHITECTURE](ARCHITECTURE.md), and [ADR 0014](adr/0014-phase-six-threat-detection.md).

Live activity tracing is a separate future phase and requires its own approval, privacy review, controlled fixtures, bounded session policy, and explicit stop behavior. Permission/AppOps modifications, disabling, quarantine, uninstallation, and automatic remediation remain out of scope.
