# Phase 6C evidence-collection architecture feasibility

Status: feasibility assessment for owner review, prepared 2026-12-06. The existing local ADB architecture remains in force. The hybrid direction below is proposed only; no companion, selective-read path, or architecture replacement is implemented or authorized.

## Purpose and boundary

Phase 6B measurements show that bounded scans can finish while leaving most of a normal inventory without detailed inspection. The purpose here is to compare ways to obtain the evidence needed for inventory identity and explainable review. This report does not measure malware-detection accuracy, change scan limits, install anything on the phone, or claim that a scan without findings establishes safety.

All real-device numbers below are either the owner's reported UI summary or previously recorded read-only Galaxy A71 service measurements. The architecture options are not prototype results. No device operation was run for this study.

## Evidence baseline

The owner reported this latest Smart Scan result for the Galaxy A71 running Android 13, primary profile 0:

| Owner-reported UI result | Value |
| --- | ---: |
| Packages in inventory | 475 |
| Permission reports | 12 |
| APK metadata attempts | 3 |
| APK bytes transferred | 256 MiB |
| Applications marked insufficient evidence | 15 |
| Applications without successful detail inspection | 460 |
| Findings | 0 |
| Scan duration | 28.4 s |

This is the owner's summary, not a run repeated during Phase 6C. The two application counts can overlap in the current report model. Zero findings does not demonstrate detection effectiveness; the scan completed with limited detail coverage.

Recorded direct Rust core/ADB measurements on the same device provide a second view. These did not use Tauri IPC or the desktop controls.

| Recorded run | Permission / APK attempts | Transfer | Peak staged APK | Duration | Coverage note |
| --- | ---: | ---: | ---: | ---: | --- |
| Smart 2 | 12 / 3 | 268,435,456 B (256 MiB scan cap) | 119,938,941 B | 28.901 s | 12 partial apps, 2 failed sections, 461 not inspected |
| Deep 2 | 48 / 12 | 744,927,711 B | 268,435,456 B (256 MiB) | 92.064 s | 49 partial apps, 1 failed section, 415 not inspected |

An earlier device measurement observed Chrome's base APK at 230,592,792 B and the six installed APK paths together at 251,701,469 B. That installed set is close to the current Smart aggregate transfer budget by itself. The owner later manually confirmed that Chrome's available metadata is displayed in the desktop details view; its framework-owned icon remains unavailable and is an accepted limitation. This does not mean that Smart can inspect Chrome plus several other packages within its aggregate budget.

The inventory path is much lighter. On the A71, `pm list users` returned 40 B in 161 ms, the package list returned 42,029 B in 175 ms, and the launcher query returned 4,691 B in 107 ms. The batched `dumpsys package` response recorded earlier was 9,901,991 B; 475 selected-profile packages matched the package list. These are one-device observations, not performance distributions.

## Which fields need APK bytes?

| Evidence field | Existing source or likely source | Whole APK needed? | Main limit |
| --- | --- | --- | --- |
| Package ID, type, version, UID, enabled state, install/update times, installer | Batched `pm` and `dumpsys package` | No | Android/OEM output and visibility vary; fields can be absent or ambiguous. |
| Launcher visibility | Fixed package-manager intent query | No | System and enterprise/profile rules make an empty result weaker than proof of no launcher. |
| Declared/requested permissions and available grants | Package-manager permission records / fixed permission inspection | No | Grant and AppOps state differ; cross-profile access is limited. |
| Special access | Fixed ADB AppOps, Settings, DevicePolicy, and DeviceIdle reads | No | Some views are profile/device scoped or inaccessible; unavailable is not denied. |
| Manifest package/version/SDK fields | Android package manager already supplies many package/version fields; APK manifest can fill selected manifest-specific data | No complete archive in principle | Binary XML and split behavior still need supported parsing. |
| Localized application labels | APK resource table and resource selection, or an Android PackageManager call | No complete archive in principle | AAPT2/resource resolution depends on the resource table and the relevant base/config split; framework resources can be inaccessible. |
| Icon pixels and adaptive icon structure | APK resource table plus selected icon/drawable entries, or `ApplicationInfo.loadIcon` in a companion | No complete archive in principle | Resource IDs can reference other entries/configurations; splits, density, adaptive layers and fallback icons complicate absence claims. |
| Descriptive signer certificate fields | APK signing block or JAR signing entries, or package-manager signing info | Not necessarily for describing certificates | A v2/v3 signature block is near the ZIP central directory, but cryptographic verification covers the signed APK content. Partial reads cannot establish whole-file validity or trust. |

The current desktop operation runs `pm path` for the selected profile/package, validates a bounded set of paths, reads selected base and needed language split APK bytes into a private temporary file, then analyzes locally. It does not retain a second full in-memory APK copy. Locale selection avoids unrelated splits when possible; resource mappings, signer parsing, and AAPT2 still operate on the selected APK file. Quick/Smart/Deep never fetch every installed APK.

## Option A - optimized ADB-only

**Demonstrated.** The existing ADB path already batches most inventory data, uses typed fixed operations, binds every read to the selected serial/transport and profile, bounds response bytes/time, streams APK data to a private staged file, checks cancellation, and invalidates stale sessions. The local metadata cache is keyed by session/profile/package identity and version/update times. Smart and Deep use sequential, bounded samples. The low output sizes and sub-second package-list/launcher calls above show that ordinary inventory collection is not the transfer bottleneck.

**Potential work.** Cache stable inventory sections within a session; avoid repeating executable validation within each poll; batch additional package-manager fields only when one stable response can be parsed safely; cache special-access device-wide probes for the scan snapshot; prioritize metadata by byte estimate only when a safe estimate exists; retain partial metadata sections on later extraction failure; and measure each ADB process before combining operations.

**Limit.** The desired labels and pixels are archive resources. Batching fixed shell requests can reduce process and round-trip overhead, but cannot make an APK resource response smaller when the full archive still has to be streamed. Increasing sample counts or transfer budgets would move the same constraint, not resolve it. ADB-only remains the strongest compatibility fallback and can continue collecting package-manager and supported special-access evidence, but the present transfer budget leaves low detailed coverage on this device.

## Option B - selective remote APK reads

**Plausible but not demonstrated.** ZIP files place their central directory and end record near the end of the file. The APK v2/v3 signing block is immediately before the central directory. A selective reader could first obtain a bounded tail, validate the end record and central-directory bounds, then request only the directory, resource table, binary manifest, and selected drawable entries. Current ADB reads use a fixed `cat` operation from offset zero; no ranged APK protocol exists today.

**Compatibility and safety costs.** The device shell does not expose one universal ZIP extractor or range API. A fixed `dd`/`toybox` range operation would need API/OEM compatibility tests, exact file-size/offset validation, signed/ZIP64 handling, cancellation, per-entry and aggregate limits, and malformed-archive tests. Central-directory offsets can be invalid or adversarial. Compressed entries still require transfer of the compressed entry bytes, and resource table lookup can depend on a large table plus split-specific resources. AAPT2 currently receives an APK file, not a synthetic partial archive; it would need a carefully specified extracted-entry input or a bounded reconstructed archive that preserves offsets and metadata.

Selective bytes could help manifest, a small icon, or descriptive certificate output for some packages, but there is no evidence yet that it will materially improve Chrome or general coverage. Android's v2 signature protects APK content, signing block, central directory and end record as a whole; validating a signer requires checking the protected content, so a central-directory/signing-block-only read must remain descriptive and cannot claim signature validity. A selective-read prototype is a research task only and must preserve the existing typed-command grammar; no raw shell or arbitrary remote paths are allowed.

## Option C - optional rootless Android inspection companion

**Platform capability is documented; SairTrace performance is unmeasured.** A small installed Android package could ask PackageManager for visible packages and obtain labels, icons, application flags, version/install fields, and requested-permission arrays without transferring each APK. `PackageInfo.requestedPermissionsFlags` can report `REQUESTED_PERMISSION_GRANTED` when permission data is requested. `ApplicationInfo.loadLabel`/`loadIcon` could provide the device's current localized label and rendered adaptive icon. LauncherApps is profile-aware and can enumerate launcher activities for profiles the caller may access. This should remove a large APK transfer for ordinary identity fields, but the exact completeness and latency are not measured here.

### Visibility, profile, and access limits

- Since Android 11, package visibility filters PackageManager queries. A package manifest can declare narrow `<queries>` entries; broad inventory generally requires `QUERY_ALL_PACKAGES`. Google Play treats that permission as restricted and requires a declaration/review. Security/antivirus is an example use case, not a grant or guaranteed approval.
- Profile access is bounded by profiles returned to the companion. A managed-profile app does not get general access to the personal profile; private-space access has additional role/permission rules. Results must carry the user/profile ID and never be merged across users.
- Ordinary app APIs expose different portions of special access. `AccessibilityManager.getEnabledAccessibilityServiceList` and `DevicePolicyManager.getActiveAdmins` can expose service/admin observations in the caller's available user context. `AppOpsManager` restricts queries for other UIDs unless the caller has privileged `WATCH_APPOPS`; `NotificationManager.isNotificationListenerAccessGranted` requires a listener belonging to the calling app; `PackageManager.canRequestPackageInstalls` checks the calling package; `VpnManager.getProvisionedVpnProfileState` is for the calling package's provisioned VPN. Usage history requires `PACKAGE_USAGE_STATS` user access and is not justified for this scanner. Do not request it.
- Overlay, install-source, battery-optimization, VPN, AppOps, and OEM-specific states need API-by-API and device/profile validation. The companion must report unknown/unavailable if the public API cannot observe another package. Keep the existing read-only ADB shell probes for supported special access and diagnostics.
- `PackageManager` labels/icons are device/locale/configuration dependent. Loading the current label is feasible; enumerating every translated string is not guaranteed by a high-level API. Returned icon drawables can be rasterized locally, but fallback icons must not be described as confirmed APK icon resources.

### Installation, privacy, and communication

Installation is a device state change and requires a separate explicit owner decision. A persistent optional companion is more appropriate than an install/use/uninstall helper for repeated scans: it avoids repeating installation and can expose stable package APIs, but has long-term signing, updating, support, package-visibility, and removal responsibilities. A temporary helper is not mutation-free and adds install plus cleanup failure modes.

A future companion should have no accounts, ads, telemetry, external service, private file access, accessibility service, device administrator role, usage-history access, VPN service, permission mutation, or remediation. It should exchange only a small typed response over a local ADB-forwarded abstract socket, bound to the explicit ADB transport and a fresh random session challenge. The protocol needs strict message sizes, schema/version validation, profile binding, timeouts, cancellation, replay resistance, and stale-session rejection. No LAN listener or unrestricted shell channel is needed.

Distribution has new risk: Android developer-verification protections began rolling out to participating stores on certified devices in selected regions, including Singapore, from 2026-09-30. The rollout and direct-install requirements must be rechecked before any companion release. Package visibility is sensitive data access even if all bytes remain local.

## Option D - hybrid

Combine the optional companion for high-volume package metadata (labels, icons, flags, version/install details, requested/granted permissions where available) with ADB for the current trusted device/session selection, supported AppOps and special-access reads, user/profile enumeration, diagnostics, and a fallback when the companion is absent or visibility is incomplete.

This divides work along Android's actual API boundaries: PackageManager can answer ordinary app metadata without APK transfer, while ADB shell currently reaches some system-level observations unavailable to a normal app. It should improve common detail coverage and reduce transfer if the companion can see the same package set. This is an engineering hypothesis, not a measured result. The two evidence sources can conflict or go stale; the UI would need source-by-source provenance and must not treat one source as unconditional truth.

## Comparison

| Dimension | A. ADB only | B. Selective remote reads | C. Optional companion | D. Hybrid |
| --- | --- | --- | --- | --- |
| Package-manager coverage | Demonstrated for visible shell results; profile-bound | Same as A for shell fields | Package visibility can omit packages without broad query permission | Companion metadata plus ADB fallback; needs reconciliation |
| Labels/icons | Requires local APK resource work | May fetch only relevant bytes for supported archives | PackageManager can return current label/icon without archive transfer | Companion supplies common metadata; APK fallback remains |
| Special access/AppOps | Current supported fixed shell probes | Same as A | Several APIs are caller-only or privileged | Keep ADB for system/shell-only observations |
| APK transfer | Measured high for Chrome and constrained scan sample | Potentially lower, unproven | No APK required for many ordinary fields | Low for normal metadata; fallback may transfer |
| Memory/storage | Bounded staged file; measured core sample excludes desktop/ADB/AAPT2 | Bounded ranges and entries still need new limits | Small metadata response expected; not measured | Adds a local protocol and small result cache; not measured |
| Android/profile compatibility | Existing tested Android 13 A71; broader support incomplete | Depends on shell tools, OEM path/output, ZIP features | Android 11+ visibility rules and accessible profiles; API coverage varies | Compatibility intersection plus ADB fallback |
| Installation/mutation | None beyond enabling ADB debugging | None | Explicit install/update/removal required | Explicit opt-in companion install; ADB-only works without it |
| Distribution | Current SDK user-managed path | Desktop only | `QUERY_ALL_PACKAGES`, developer verification, signing/update lifecycle | Same companion obligations plus desktop ADB prerequisites |
| Implementation/maintenance | Lowest new complexity, but transfer ceiling remains | High archive/range/parser complexity | Medium-high Android client and secure protocol work | Highest overall; two collectors and conflict handling |

Qualitative ratings describe engineering implications, not benchmark values. No complete cost or performance model exists for C or D.

## Recommendation for review

**Proposed direction: D, optional hybrid, with ADB-only fallback.** First conduct a separately authorized, non-installing protocol/API design and isolated-emulator companion prototype. Do not replace the ADB architecture or add companion code until the owner approves that next scope. Preserve ADB as the default available path. A companion should be optional and user-installed only after the package visibility declaration, distribution route, update/signing ownership, local channel, profile model, and privacy review are settled.

Do not prioritize B as the main coverage solution. A bounded selective-read experiment may still be useful for a small subset of metadata, but its uncertain shell compatibility and archive/signature complexity are not as promising as PackageManager for common label/icon/flag fields. Continue low-risk A improvements in parallel: retain bounded caches, reuse session-scoped inventory/special-access observations, measure subprocess overhead, and present partial metadata rather than failing a whole package when a resource is unavailable.

## Benign Android fixture validation plan

`fixtures/android-detection-lab` is source-only, benign, and has not been built or installed. It pins AGP 9.5.0 and compile SDK 36 and now includes a Windows Gradle Wrapper pinned to 9.9.3 with the official distribution checksum. The current host has Temurin JDK 25.0.5, cached Gradle 9.9.3, Platform-Tools 37.0.3 and Build-Tools 36.0.0, but `C:\Android\platforms` is missing. The cached Gradle executable fails during native-service initialization (`native-platform.dll`) before reading the project. AGP 9.5 lists JDK 17 and Gradle 9.6.0 as its default/minimum pair; Gradle 9.9.3 itself supports running on JDK 25, but this AGP/JDK pairing has not been build-tested. Platform 36 and successful Gradle startup are still prerequisites. Exact installation and build commands are in the fixture README. Do not check APKs, device identifiers, SDK binaries, or signing keys into Git.

Run only in an isolated disposable Android emulator or a dedicated test device. Do not install on the owner's Galaxy A71 without separate written authorization. Do not enable any test special access automatically.

| Scenario | Expected result and acceptance check |
| --- | --- |
| Normal app, ordinary launcher app, and inert background service | No finding from app kind, background service, permission declaration, or ordinary icon/label alone. |
| Blank and whitespace-only labels | A review indicator only when APK resource extraction confirms the exact value; package ID remains visible. |
| Fully transparent and absent icon | A review indicator only when icon extraction succeeds and confirms absence/alpha. A fallback/unavailable/framework icon must stay unknown/partial. |
| No launcher activity | No finding from launcher absence alone; package remains discoverable in inventory. |
| Sensitive permission declared, then separately granted/denied in the emulator | Declaration is separate from the explicit current-user grant. Unknown or inaccessible grant is not denied. |
| Accessibility and device-admin test components | Install does not enable either. Only after an operator manually enables in the disposable emulator should matching package-scoped active evidence appear; operator manually disables afterward. |
| Combined synthetic indicators | Expected versioned rule(s) appear with their exact contributing evidence; no malware verdict or probability. Benign controls remain finding-free. |
| Unavailable/malformed resource data, conflicting evidence, cancellation, profile/session change | Independent sections survive; failed/unknown facts do not become absence/denial; stale findings are discarded. |

Objective acceptance: all fixture variants build reproducibly; normal/background/no-launcher controls create no identity or combination finding; blank/transparent/combined cases produce only their configured deterministic rule IDs with matching evidence; failed extraction produces no confirmed-missing-resource rule; expected user/profile/session identity is retained; temporary files are removed; resource and time caps hold; cancellation and stale session tests pass. Record APK hashes and emulator/API image versions locally, but do not commit private APK content. This evaluates parser/rule behavior on controlled benign fixtures only and does not establish malware-detection accuracy or false-positive rates in real-world applications.

## Open questions

- Can the product obtain and retain a lawful `QUERY_ALL_PACKAGES` path for the chosen Android distribution channel?
- Who owns companion signing keys, releases, review, and updates, and how does a desktop owner verify the helper?
- Which profile contexts are in scope, particularly managed work profiles and Android private space?
- What evidence should remain ADB-only, and how should conflicting PackageManager/ADB observations be presented?
- What measured coverage, transfer, memory, cancellation, and compatibility thresholds would justify an optional companion?
- Does selective range retrieval provide a meaningful field-specific saving on current Android 13/OEM tools without compromising archive validation?

## Phase 6D evidence and feasibility update (2026-12-06)

The reported Smart Scan transfer exhaustion occurred because an APK metadata attempt was allowed to consume the remaining aggregate allowance; the scan did not estimate candidate APK bytes before opening the streamed `adb exec-out cat` operation. The transfer itself was file-backed and bounded, so this was a scheduling/fairness problem rather than a Rust full-APK buffer. The existing 256 MiB Smart aggregate cap was not changed. A new ADB-only preflight uses a bounded `stat -c %s` for only the selected base and, if needed, one locale split. The core gives each selected metadata candidate a fixed equal share of the existing aggregate. It skips a candidate before transfer if its estimate exceeds that share. Existing output, archive, staging, time, cancellation and session limits still govern the actual read. The fixed shares are not recycled, intentionally leaving some aggregate capacity unused rather than letting one large APK take later candidates' reservation.

One read-only direct-service Smart run on the authorized Galaxy A71 / Android 13, primary profile, after this change had 475 inventory packages, 12 permission inspections, four APK size estimates, one metadata inspection, three metadata candidates deferred before transfer, 17,866,694 APK bytes transferred, 17,866,694 peak staged bytes, 12,090 ms duration, zero failed sections, 937 skipped detail sections, 462 applications with neither detail section inspected, and zero findings. The scan was partial. This result does not establish safety or detection accuracy. A previous direct-service sample used four metadata inspections and 173,745,729 bytes in 24,171 ms; its rotating candidates and cache state differed, so the duration and byte difference is not a controlled performance comparison. The owner-reported earlier 256 MiB / one-attempt failure remains the motivating report. No peak process memory sample was collected in this Phase 6D scan; staged-byte peak is not RAM use.

The new preflight makes A materially more predictable without changing ADB-only architecture, but adds up to four/twelve bounded estimate operations per Smart/Deep scan and can reduce detail coverage when each selected APK exceeds its share. The one sample above deferred three candidates and left most applications uninspected, so it is a fairness correction, not a coverage solution. Batched path/size queries and reuse of profile/session reads remain optimization candidates; they need to be assessed against the typed-command grammar and measured per-operation process cost.

The four-option feasibility recommendation remains **D, an optional hybrid with an ADB-only fallback**, as a proposal for review only. PackageManager is the strongest prospective source for ordinary labels/icons/package flags without APK transfer, while ADB remains useful for explicit device/session binding, profile listing, diagnostics and shell-visible special-access evidence. Android package visibility since Android 11 can hide applications; broad visibility may require the restricted `QUERY_ALL_PACKAGES` permission and a distribution review. Several special-access APIs are caller-scoped, so a helper would not remove the current unknown/unavailable states. A companion would add installation, signing/update, local-protocol, profile-isolation, privacy and conflicting-source risks. ADB remains implemented and authoritative; B remains an unproven high-complexity experiment; C and D have no SairTrace prototype or measured coverage/performance. No companion, selective remote APK protocol or architecture replacement is authorized.

The recommendation is grounded in Android's official [AGP 9.5 requirements](https://developer.android.com/build/releases/agp-9-5-0-release-notes), [package visibility guidance](https://developer.android.com/training/package-visibility), and [Google Play `QUERY_ALL_PACKAGES` policy](https://support.google.com/googleplay/android-developer/answer/10158779?hl=en). These describe platform/distribution constraints; the companion benefits above remain hypotheses pending an authorized prototype.
