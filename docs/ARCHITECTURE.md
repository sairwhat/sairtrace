# Architecture

## Proposed workspace

Phase 0 established the root workspace, `sairtrace-core`, the thin `src-tauri` host, and React UI. Phase 1 added responsive navigation, Simple/Advanced modes, design tokens, and accessible state panels. Phase 2 adds the platform-independent device contract and the `sairtrace-adb` adapter. The core still has no Tauri dependency; the host composes the adapter and maps it to a narrow DTO/IPC surface. Inventory, scanning, persistence, mutation, and the later adapters remain out of scope until authorized.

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

`DeviceService` currently exposes refresh, explicit selection, selection clearing, and supported metadata reads. Core types (`DeviceId`, connection states, cancellation token, metadata, and structured errors) have no Tauri or process dependency. `sairtrace-adb` implements the contract with fixed ADB operations and testable process execution. Future contracts include inventory, APK inspection, detection, trace, remediation, and history; they are not implemented in this phase.

The Phase 2 desktop overview polls connection state every five seconds while open and stops polling when the view closes. It presents ready, unauthorized, offline, and unsupported states without exposing full serials. A masked serial suffix distinguishes entries with similar labels. Metadata is a separate explicit request after operator authorization and one-device selection. The implemented fields are manufacturer, model, Android release, and API level; absent or invalid fields stay unavailable.

Core records: `DeviceSession { session_id, transport_identity, generation, capabilities }`; `AppKey { session_id, user_id, package_id }`; `AppSnapshot { key, version, collected_at, evidence_fields, protection_state }`; `Observation { source, observed_at, status, value, diagnostic_code }`; `Finding { rule_id, rule_version, signal_strength, explanation, evidence_refs }`; `ActionPlan { action_id, target, expected_state, expiry, warnings }`; `ActionResult { command_outcome, verified_state, verification_time }`. Use explicit enums for unsupported, unavailable, permission denied, parse failed and stale. Never collapse unknown to false. IDs and timestamps have defined scope; monotonic clock for timeouts, UTC for history.

## ADB and process security

Resolve ADB only below absolute configured SDK roots (`ANDROID_SDK_ROOT`, `ANDROID_HOME`) or the platform's standard Android SDK location; do not search `PATH`, the current directory, or accept an executable path through IPC. Reject invalid path structure, canonicalize the executable, and validate its `adb version` banner before discovery. Show version and discovery source, never the full host path. The app does not download or bundle SDK binaries; user-managed official Platform-Tools installation remains subject to distribution/legal review.

Phase 2 permits only `version`, `devices -l`, and fixed `-s <validated serial> -t <current transport ID> shell getprop <fixed property>` operations. Device-side property names are constants; serial and numeric transport IDs use narrow grammars. If `devices -l` lacks a transport ID, the device remains visible but cannot be selected. Reconnects receive new IDs and expire the prior session. Remove `ANDROID_SERIAL` and ADB server address/socket overrides from child environments so requests cannot silently target another configured server/device. Use argument arrays, bounded stdout/stderr, operation-specific deadlines, cancellation, and kill only the ADB client child. Never kill the shared local ADB server. The Tauri capability grants only five generated typed commands (refresh, cancel, select, clear selection, and metadata read); frontend IPC cannot set an executable, serial, arbitrary arguments, or shell command. Full serials remain inside the adapter; the UI shows only a masked suffix to distinguish devices with similar labels. USB and local emulator are supported transports; network ADB is identified but rejected in this phase.

## IPC, local data and network

Bundle frontend locally; restrictive CSP, no remote privileged WebViews; restrict Tauri capabilities and explicitly authorize registered commands. DTO validation, backend state/policy checks and opaque session/action handles are mandatory even for local frontend. No generic shell/filesystem plugin exposure. Sanitize labels and render as text, not HTML. Decode icons with bounds; do not render untrusted SVG as executable markup.

SQLite is proposed for settings, structured scan evidence and remediation journal. Version schema, enable integrity constraints, use transactional migrations and parameterized queries. Persist action intent before execution; after crash reconcile read-only rather than replay. Minimize identifiers; use local device aliases/opaque IDs and do not export serials by default. APK temporary files use private directories, bounded size and cleanup on cancel/startup. Never persist ADB private keys or raw logs in app DB. DB errors block mutation if journaling is required. No cloud dependencies; optional reputation and update adapters remain separate and opt-in/user-controlled.

## Error and concurrency policy

Typed errors expose safe user-facing messages and redacted diagnostic codes. Distinguish transport failures from parser failures and explicit command failures. Read-only requests may retry in bounded fashion; destructive operations never auto-retry. Use Tokio or equivalent bounded async execution, cancellation tokens and supervised tasks. UI events carry session and scan IDs; discard stale events. Use fake adapters for tests and avoid fabricated production fallbacks.
