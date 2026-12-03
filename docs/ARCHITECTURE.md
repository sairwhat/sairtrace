# Architecture

## Proposed workspace

Phase 0 creates the root workspace, `sairtrace-core`, the thin `src-tauri` host, and the React UI. Phase 1 adds responsive navigation, Simple/Advanced presentation modes, design tokens, and reusable accessible state panels. The core crate remains platform-independent and forbids unsafe Rust. There are no device adapters, service implementations, registered Tauri commands, scanning or mutation features; the window has no Tauri API permissions. Every device-dependent view states that data is unavailable, and the shell uses no device fixtures. The remaining crates below are created only in their authorized phases.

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
    sairtrace-apk/           # bounded APK inspection adapters
    sairtrace-storage/       # SQLite migrations and repositories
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

`DeviceService`: enumerate, select, capability probe, session invalidation. `InventoryService`: list and inspect packages for explicit user. `ApkInspector`: metadata, split set, resource resolution, hashes, signature verification. `DetectionService`: immutable snapshot + ruleset → findings and coverage. `TraceService`: bounded stream → normalized observations and incident correlations. `RemediationService`: preview, confirm, execute, verify. `HistoryRepository`: structured scan and action records. Names illustrative; use domain types rather than strings everywhere.

Core records: `DeviceSession { session_id, transport_identity, generation, capabilities }`; `AppKey { session_id, user_id, package_id }`; `AppSnapshot { key, version, collected_at, evidence_fields, protection_state }`; `Observation { source, observed_at, status, value, diagnostic_code }`; `Finding { rule_id, rule_version, signal_strength, explanation, evidence_refs }`; `ActionPlan { action_id, target, expected_state, expiry, warnings }`; `ActionResult { command_outcome, verified_state, verification_time }`. Use explicit enums for unsupported, unavailable, permission denied, parse failed and stale. Never collapse unknown to false. IDs and timestamps have defined scope; monotonic clock for timeouts, UTC for history.

## ADB and process security

Resolve a trusted explicit executable path from configured SDK locations or user-approved selection, show version/provenance, avoid current-directory lookup and unsafe DLL search. No automatic install until acquisition policy approved. Use argument arrays, fixed operation allowlists, strict validation of serial/user/package/path arguments and remote-shell escaping where unavoidable. Do not allow arbitrary shell fragments. Every device command uses explicit target; capability-probe commands and parsers are version-tested. Treat output as hostile; byte/time limits, kill child on cancellation/timeout, bounded streaming queues. Do not kill a shared ADB server on app exit; stop only owned child processes. Reject changed target identity before operations, and mark in-flight mutation uncertain on disconnect. Use per-device mutation serialization and generation checks; never claim atomicity across ADB calls.

## IPC, local data and network

Bundle frontend locally; restrictive CSP, no remote privileged WebViews; restrict Tauri capabilities and explicitly authorize registered commands. DTO validation, backend state/policy checks and opaque session/action handles are mandatory even for local frontend. No generic shell/filesystem plugin exposure. Sanitize labels and render as text, not HTML. Decode icons with bounds; do not render untrusted SVG as executable markup.

SQLite is proposed for settings, structured scan evidence and remediation journal. Version schema, enable integrity constraints, use transactional migrations and parameterized queries. Persist action intent before execution; after crash reconcile read-only rather than replay. Minimize identifiers; use local device aliases/opaque IDs and do not export serials by default. APK temporary files use private directories, bounded size and cleanup on cancel/startup. Never persist ADB private keys or raw logs in app DB. DB errors block mutation if journaling is required. No cloud dependencies; optional reputation and update adapters remain separate and opt-in/user-controlled.

## Error and concurrency policy

Typed errors expose safe user-facing messages and redacted diagnostic codes. Distinguish transport failures from parser failures and explicit command failures. Read-only requests may retry in bounded fashion; destructive operations never auto-retry. Use Tokio or equivalent bounded async execution, cancellation tokens and supervised tasks. UI events carry session and scan IDs; discard stale events. Use fake adapters for tests and avoid fabricated production fallbacks.
