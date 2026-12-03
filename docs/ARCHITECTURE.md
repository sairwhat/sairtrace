# Architecture

## Proposed workspace

Phase 0 established the root workspace, `sairtrace-core`, the thin `src-tauri` host, and React UI. Phase 1 added responsive navigation, Simple/Advanced modes, design tokens, and accessible state panels. Phase 2 added the platform-independent device contract and the `sairtrace-adb` adapter. Phase 3 adds a typed application inventory port in the independent Rust core and fixed read-only ADB operations. The host composes the adapter and maps it to a narrow DTO/IPC surface. Persistence, scanning, mutation, and later adapters remain out of scope.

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
    sairtrace-apk/           # bounded APK inspection adapters (later phase)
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

The Phase 2 desktop overview polls connection state every five seconds while open and stops polling when the view closes. It presents ready, unauthorized, offline, and unsupported states without exposing full serials. A masked serial suffix distinguishes entries with similar labels. Metadata is a separate explicit request after operator authorization and one-device selection. The implemented fields are manufacturer, model, Android release, and API level; absent or invalid fields stay unavailable.

Inventory records are keyed by the current backend `DeviceId`, connection revision, Android user ID and package ID. The inventory UI stores only an in-memory snapshot, discards it when the selected device/revision changes, and renders at most 100 package rows per page. It searches package IDs because label/icon extraction is outside this phase. Launcher absence is a package-manager observation only and is never a threat classification.

## ADB and process security

Resolve ADB only below absolute configured SDK roots (`ANDROID_SDK_ROOT`, `ANDROID_HOME`) or the platform's standard Android SDK location; do not search `PATH`, the current directory, or accept an executable path through IPC. Reject invalid path structure, canonicalize the executable, and validate its `adb version` banner before discovery. Show version and discovery source, never the full host path. The app does not download or bundle SDK binaries; user-managed official Platform-Tools installation remains subject to distribution/legal review.

ADB child processes always receive an explicit validated serial and current transport ID. Phase 2 uses fixed `version`, `devices -l`, and constant-property `getprop` operations. Phase 3 adds only these fixed read-only requests: `pm list users`; `pm list packages -U -i --show-versioncode --user <numeric user>`; one batched `dumpsys package`; and `cmd package query-activities --brief --components --user <numeric user>` for the MAIN/LAUNCHER intent. No frontend package string, shell argument, executable path, or arbitrary command is accepted. User IDs are numeric and are checked against a fresh `pm list users` response before package listing. No package identifier is passed back to the device.

The batch package dump is capped at 16 MiB per output stream with a 30-second timeout; package and launcher output each have smaller operation-specific caps and deadlines. The parser accepts at most 4,096 package rows and 64 profiles; exceeding a hard limit fails the request without presenting a truncated inventory. It parses the active `Packages:` section and ignores the separate hidden factory-package section. The dump can include metadata for multiple Android profiles; the adapter keeps it only in process memory and exposes enabled state only for the selected profile. Package labels, icons and raw output are neither extracted nor persisted. If the optional dump or launcher query fails, the base package list can be returned as partial with unknown fields; list-package failure, malformed essential output, cancellation and session loss remain explicit errors.

The Tauri capability grants only the typed device commands plus profile listing and inventory read. Child environments remove `ANDROID_SERIAL` and ADB server address/socket overrides. Output is bounded; operations have deadlines and cancellation; only the ADB client child is killed, never the shared server. If `devices -l` lacks a transport ID, the device remains visible but cannot be selected. Reconnects expire the prior session. Full serials stay in the adapter; the UI shows a masked suffix on Overview. USB and local emulator are supported; network ADB is rejected.

## IPC, local data and network

Bundle frontend locally; restrictive CSP, no remote privileged WebViews; restrict Tauri capabilities and explicitly authorize registered commands. DTO validation, backend state/policy checks and opaque session/action handles are mandatory even for local frontend. No generic shell/filesystem plugin exposure. Sanitize labels and render as text, not HTML. Decode icons with bounds; do not render untrusted SVG as executable markup.

SQLite is proposed for settings, structured scan evidence and remediation journal. Version schema, enable integrity constraints, use transactional migrations and parameterized queries. Persist action intent before execution; after crash reconcile read-only rather than replay. Minimize identifiers; use local device aliases/opaque IDs and do not export serials by default. APK temporary files use private directories, bounded size and cleanup on cancel/startup. Never persist ADB private keys or raw logs in app DB. DB errors block mutation if journaling is required. No cloud dependencies; optional reputation and update adapters remain separate and opt-in/user-controlled.

## Error and concurrency policy

Typed errors expose safe user-facing messages and redacted diagnostic codes. Distinguish transport failures from parser failures and explicit command failures. Read-only requests may retry in bounded fashion; destructive operations never auto-retry. Use Tokio or equivalent bounded async execution, cancellation tokens and supervised tasks. UI events carry session and scan IDs; discard stale events. Use fake adapters for tests and avoid fabricated production fallbacks.
