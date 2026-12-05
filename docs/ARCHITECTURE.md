# Architecture

## Proposed workspace

Phase 0 established the root workspace, `sairtrace-core`, the thin `src-tauri` host, and React UI. Phase 1 added responsive navigation, Simple/Advanced modes, design tokens, and accessible state panels. Phase 2 added the platform-independent device contract and the `sairtrace-adb` adapter. Phase 3 added a typed application inventory port in the independent Rust core and fixed read-only ADB operations. Phase 4 added a separate `sairtrace-apk` analyzer used by the ADB adapter for local APK resource, manifest, and certificate metadata. Phase 5 added a typed permission inspection port in the independent core and fixed, read-only package-manager/AppOps/settings probes. Phase 6 adds deterministic evidence normalization, versioned rules, contextual assessment, findings, and bounded scan orchestration to the independent core. The host composes the services and maps them to narrow DTO/IPC surfaces. Scan results are transient; persistence, activity tracing, mutation, and later adapters remain out of scope.

```text
sairtrace/
  Cargo.toml                 # Rust workspace
  Cargo.lock
  pnpm-lock.yaml
  package.json
  src/                       # React desktop UI
  src-tauri/                 # thin Tauri host, IPC and capabilities
  crates/
    sairtrace-core/          # domain, service contracts, rules and safety policy
    sairtrace-adb/           # process runner, transport and parsers
    sairtrace-apk/           # bounded local APK inspection; independent of Tauri and ADB
    sairtrace-storage/       # SQLite migrations and repositories (later phase)
  tests/fixtures/            # synthetic or authorized redacted data
  docs/
  .github/workflows/
```

Create crates only when their phase needs them. This layout is a proposal; adjust by ADR if existing repository structure warrants it. Core must not depend on Tauri, concrete ADB process implementation, SQLite or frontend types. Adapters implement core ports; Tauri composes services and maps DTOs. React has no direct shell access. A future CLI can reuse the same policy and services.

```mermaid
flowchart TD
  UI[React UI] --> IPC[Validated Tauri commands]
  IPC --> CORE[Core use cases and policy]
  CORE --> ADB[ADB adapter]
  CORE --> APK[APK adapter]
  CORE --> DB[Storage adapter]
  ADB --> PHONE[Authorized Android device]
  APK --> TOOLS[Approved local APK tools]
  DB --> SQLITE[(Local SQLite)]
```

## Service contracts

`DeviceService` exposes refresh, explicit selection, selection clearing, and supported metadata reads. `ApplicationInventoryService` exposes selected-device profile listing and a typed per-user inventory snapshot. Its core types include `AndroidUserId`, explicit known/unavailable/unsupported/unknown observations, application kind and enabled-state enums, launcher visibility, and completeness issues. Neither core port depends on Tauri or a process implementation. `sairtrace-adb` implements both with testable, fixed operations; Tauri maps them to typed DTOs and bounded background tasks.

`ApplicationPermissionService` accepts only a selected profile ID and validated package ID, and returns typed permission requests/grants, AppOps modes, special-access states, evidence provenance/scopes, completeness and platform limitations. Permission and AppOps state is distinct from service declaration and active profile settings. The service never equates missing rows with denial: only explicit package-manager grant values, AppOps modes, enabled component lists, device-policy rows, or allowlist entries support positive state claims. Missing/unavailable/unsupported/malformed output stays explicit or unknown. The core port depends on no Tauri or ADB implementation.

`sairtrace-core::detection` defines `ScanDataSource` and the scan use case. Collection, normalization, rule evaluation, contextual assessment, and finding generation are separate functions. Evidence facts carry source, collection state, reliability, freshness, and an observation timestamp. Stable rule identifiers include an explicit version. The engine never assigns a malware probability or numeric risk score. Concern level, confidence in cited evidence, and scan coverage are independent values. Classification requires both metadata and permission sections to be complete before an unmatched application can be labeled `NoConcerningFindings`; otherwise the result is `InsufficientEvidence`.

The scan source is implemented by `sairtrace-adb`; the core has no Tauri dependency. The Tauri command accepts an allowlisted strategy plus the expected device ID, session revision, and profile ID. Before inventory collection, the adapter verifies the expected selected session. A scan-selection lease prevents refresh or selection changes during orchestration, while each ADB read remains pinned to the serial and transport ID and validates its returned session/profile/package binding. A session change discards scan results. Progress events carry operation/session/profile identity, stage, attempt counts, current package, and APK bytes. Cancellation stops future scheduling and returns only partial results for the bound session.

Scan operations are sequential (maximum concurrency 1) because the device service serializes ADB access. Fixed budgets are: Quick 0 permission / 0 metadata / 0 APK bytes / 1 minute; Smart (default) 12 permission / 4 metadata / 256 MiB aggregate transfer / 256 MiB peak staging / 6 minutes; Deep 48 permission / 12 metadata / 768 MiB aggregate transfer / 256 MiB peak staging / 15 minutes. Existing per-APK and per-request extraction, output, parser, timeout, and cleanup bounds still apply. Metadata reuses the session/profile/package/version/update-time cache; findings and scan reports are not persisted or cached.

The Phase 2 desktop overview polls connection state every five seconds while open and stops polling when the view closes. It presents ready, unauthorized, offline, and unsupported states without exposing full serials. A masked serial suffix distinguishes entries with similar labels. Metadata is a separate explicit request after operator authorization and one-device selection. The implemented fields are manufacturer, model, Android release, and API level; absent or invalid fields stay unavailable.

Inventory records are keyed by the current backend `DeviceId`, connection revision, Android user ID and package ID. The inventory UI stores only an in-memory snapshot, discards it when the selected device/revision changes, and renders at most 100 package rows per page. Phase 3 inventory starts with package-ID search. Phase 4 metadata is fetched only for the explicitly selected package; localized labels can then be searched, and a sanitized PNG icon and manifest/certificate details are shown in its detail view. Launcher absence is a package-manager observation only and is never a threat classification.

## ADB and process security

Resolve ADB only below absolute configured SDK roots (`ANDROID_SDK_ROOT`, `ANDROID_HOME`) or the platform's standard Android SDK location; do not search `PATH`, the current directory, or accept an executable path through IPC. Reject invalid path structure, canonicalize the executable, and validate its `adb version` banner before discovery. Show version and discovery source, never the full host path. The app does not download or bundle SDK binaries; user-managed official Platform-Tools installation remains subject to distribution/legal review.

ADB child processes always receive an explicit validated serial and current transport ID. Phase 2 uses fixed `version`, `devices -l`, and constant-property `getprop` operations. Phase 3 adds only these fixed read-only requests: `pm list users`; `pm list packages -U -i --show-versioncode --user <numeric user>`; one batched `dumpsys package`; and `cmd package query-activities --brief --components --user <numeric user>` for the MAIN/LAUNCHER intent. Phase 4 adds `pm path --user <numeric user> <validated package ID>` and `exec-out cat <validated package-manager APK path>`. Phase 5 adds `dumpsys package <validated package ID>`, `cmd appops get --user <numeric user> <validated package ID>`, three allowlisted `settings --user <numeric user> get secure <fixed key>` reads, `dumpsys device_policy`, and `dumpsys deviceidle`. Package IDs, users, serials and transport IDs are constrained before building the fixed argument arrays; no frontend can supply ADB arguments, paths, settings keys, or arbitrary commands. User IDs are checked against a fresh `pm list users` response. Every device operation remains bound to the selected serial and transport session.

The batch package dump is capped at 16 MiB per output stream with a 30-second timeout; package and launcher output each have smaller operation-specific caps and deadlines. The parser accepts at most 4,096 package rows and 64 profiles; exceeding a hard limit fails the request without presenting a truncated inventory. It parses the active `Packages:` section and ignores the separate hidden factory-package section. The dump can include metadata for multiple Android profiles; the adapter keeps it only in process memory and exposes enabled state only for the selected profile. Package labels, icons and raw output are neither extracted nor persisted. If the optional dump or launcher query fails, the base package list can be returned as partial with unknown fields; list-package failure, malformed essential output, cancellation and session loss remain explicit errors.

Permission reads use a 90-second end-to-end deadline. Package permission text is capped at 4 MiB, based on a measured 2,413,992-byte Google Play services response from the authorized Galaxy A71 / Android 13; this is a fixed bound, not a general guarantee for large package dumps. Device-policy output is capped at 2 MiB; device-idle output at 1 MiB; AppOps/settings output uses the 64 KiB control-output cap. Individual operations have 5–15 second deadlines. Parsed profile-level settings/admin/VPN and device-wide exemption context is held in a maximum 2 MiB in-memory cache for 30 seconds, keyed by device session and profile, and cleared on selection/session invalidation. This cache holds parsed state only, never raw output. Each permission probe reports a typed outcome and safe byte/row diagnostics in Advanced Mode; raw ADB output is not retained or exposed. A probe that exceeds a byte or parsed-row bound is stopped and marked unavailable while independently successful report sections remain available. Unsupported format, malformed data, platform unavailability, and explicit absence remain distinct.

The Tauri capability grants only typed device commands plus profile listing, inventory read, selected-package metadata/permission reads, and typed threat scanning. Scan strategy input is allowlisted; no arbitrary shell/ADB arguments, filesystem paths, or executables are accepted. Child environments remove `ANDROID_SERIAL` and ADB server address/socket overrides. Output is bounded; operations have deadlines and cancellation; only the ADB client child is killed, never the shared server. If `devices -l` lacks a transport ID, the device remains visible but cannot be selected. Reconnects expire the prior session. Full serials stay in the adapter; the UI shows a masked suffix on Overview. USB and local emulator are supported; network ADB is rejected.

## APK metadata processing

`sairtrace-core` owns typed metadata values and the `ApplicationMetadataService` port. `sairtrace-apk` implements parsing/rendering without depending on Tauri or ADB; `sairtrace-adb` resolves the selected profile's APK paths, transfers one validated base/split archive at a time, checks the inventory identity before and after processing, and composes the result. The frontend cannot provide an executable or APK path. AAPT2 is discovered only under user-managed Android SDK Build-Tools roots; it is not bundled, installed, or downloaded by SairTrace.

Each APK is capped at 256 MiB and an inspection at 320 MiB transferred, with at most 16 validated package-manager paths and a 180-second end-to-end deadline. Although the path response may list base plus many splits, the metadata service reads the base first and at most one language split, and only if the base lacks the requested locale. ABI, density, and unrelated locale splits are not transferred for labels, manifest fields, icons, or signer metadata. ADB stdout is streamed to one private short-lived host file; the full APK is not accumulated in a Rust byte vector. The file-backed ZIP/signature readers and local AAPT2 process operate on that staged file, which is removed on normal completion or error unwinding. Unix staging directories use mode 0700; Windows uses the owner-scoped temporary-directory ACL. A crash can leave the temporary file for manual cleanup.

APK parsing retains separate bounds: 10,000 ZIP entries, 4 MiB central directory, 4 MiB APK signing block, 20,000 resource rows scanned per requested-reference pass, 2 MiB AAPT2 badging/XML output, 8 MiB resource output, 1 MiB per icon asset, 512x512 decoded image dimensions, and 256 KiB generated PNG bytes. Resource values are needed to resolve icon file references; AAPT2 has no per-resource filter and `--no-values` omits those references. The parser therefore scans only requested resource IDs and stops when they are resolved, while retaining the existing output and row caps. An Android framework resource is detected before `dump resources`; when a required icon layer refers outside the package APK (as Chrome's adaptive background does), the icon is explicitly unavailable and a typed warning is returned while label, manifest, and signer observations remain available. Resource-output, row-scan, and icon-asset bounds, unreadable icon entries, and unsupported icon resource formats are reported as icon-scoped warnings so they do not discard independently successful fields. Cancellation and timeouts still abort the operation and stale-session results remain discarded. The local in-memory metadata cache remains limited to 64 entries / 8 MiB / 10 minutes and keyed by selected session, profile, package, version code and update time; inventory refresh/session change invalidates stale results. No APK or extracted raw resource is cached or persisted.

The file-backed design removes full-APK-sized Rust buffers from transfer and signer parsing. It still retains bounded parser structures and outputs (ZIP index, AAPT2 text, selected asset and certificate metadata), and AAPT2 is not OS-memory-sandboxed. No peak working-set benchmark has been recorded; the limits above are input/output bounds, not an RSS guarantee.

Labels retain locale and distinguish missing, blank, whitespace-only and available text. Raster PNG/WebP icons are bounded and normalized to PNG data URLs; fully transparent images are explicitly represented. Adaptive icons are composed from supported color/raster/vector layers on centered, aspect-preserving bounded canvases. Vector drawables are converted from a strict allowlist of path attributes into a generated SVG document before rasterization; unsupported transforms/resources remain unsupported. Signer certificate fields are descriptive extraction only: SairTrace does not claim cryptographic signature verification or certificate trust. Missing or transparent icons and labels are neutral metadata observations, not malware classifications.

## IPC, local data and network

Bundle frontend locally; restrictive CSP, no remote privileged WebViews; restrict Tauri capabilities and explicitly authorize registered commands. DTO validation, backend state/policy checks and opaque session/action handles are mandatory even for local frontend. No generic shell/filesystem plugin exposure. Sanitize labels and render as text, not HTML. Decode icons with bounds; do not render untrusted SVG as executable markup.

SQLite is proposed for settings, structured scan evidence and remediation journal. Version schema, enable integrity constraints, use transactional migrations and parameterized queries. Persist action intent before execution; after crash reconcile read-only rather than replay. Minimize identifiers; use local device aliases/opaque IDs and do not export serials by default. APK copies use a unique short-lived host temp directory (0700 on Unix) and are removed on normal completion or error unwinding; a crash can leave a file for manual cleanup. No archive member paths are extracted. Never persist ADB private keys or raw logs/APKs in app DB. DB errors block mutation if journaling is required. No cloud dependencies; optional reputation and update adapters remain separate and opt-in/user-controlled.

## Error and concurrency policy

Typed errors expose safe user-facing messages and redacted diagnostic codes. Distinguish transport failures from parser failures and explicit command failures. Read-only requests may retry in bounded fashion; destructive operations never auto-retry. Use Tokio or equivalent bounded async execution, cancellation tokens and supervised tasks. UI events carry session and scan IDs; discard stale events. Use fake adapters for tests and avoid fabricated production fallbacks.
