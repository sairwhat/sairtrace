# ADR 0015: Phase 6A scan IPC, diagnostics, and workstation UX

- Status: Phase 6A authorized and implementation locally verified; owner visual/device acceptance pending. Phase 6 approval and merge are not authorized by this ADR.
- Date: 2026-12-06.
- Approval: The owner authorized Phase 6A stabilization, diagnostics, redesign, local and read-only Galaxy A71 verification, documentation, and branch commit/push. The owner explicitly withheld Phase 6 acceptance, merge, and Phase 7.

## Context

The owner observed Smart Scan failing with a generic connection message while refresh did not help and Advanced Mode lacked useful diagnostics. The frontend awaited progress from a global Tauri event; the window capability did not grant the event-listening permission. In addition, the scan command was missing from the generated command permission manifest and its explicit command permission. Either authorization failure can reject the UI request before the Rust scan orchestration reaches inventory or ADB. The generic frontend fallback incorrectly described this class of IPC failure as a connection problem.

Simple and Advanced modes also lacked a consistent user/technical split, and the shell presented implementation-oriented content rather than a clear inspection workspace. The request assumed shadcn/ui components existed, but the checked-in dependencies and component tree contain no shadcn/ui implementation.

## Decision

Keep `run_threat_scan` as a narrow typed Tauri command and add it to the command manifest with a single allow-only command permission. Replace global progress events with a `Channel<ThreatScanProgressDto>` attached to the scan invocation. Keep request fields typed, camelCase, allowlisted, and reject unknown fields. Do not add global event listening permissions or widen the window capability.

Map backend errors to structured, sanitized diagnostics with known code, operation, stage, retry advice, partial-result availability, and bounded observed/limit byte counts when present. The UI validates each field and uses known-code copy instead of trusting arbitrary backend text. Simple Mode gets a plain explanation and actionable next step; Advanced Mode gets an expandable structured view and sanitized copy action. Never include raw device output, serial, or private app data. Do not suggest reconnection unless the error indicates connection/authorization state.

Retain the existing React, TypeScript, and Tailwind 4 stack. Use local accessible primitives and semantic `--st-*` tokens for the workstation redesign. Add local allowlisted theme/mode/strategy preferences, but do not persist device, inventory, scan, or finding data. Keep scan rendering progressive and bounded. Record the design contract in [DESIGN_SYSTEM](../DESIGN_SYSTEM.md).

## Alternatives considered

- **Grant broad/global event listening:** rejected; it widens IPC capability beyond the scan invocation.
- **Keep global event API and only edit its error text:** rejected; it would not repair the capability rejection or provide operation-scoped messages.
- **Pass JSON event names or raw ADB input through IPC:** rejected; progress is typed and command-scoped, while device commands remain fixed in the backend.
- **Trust arbitrary error strings from IPC:** rejected; frontend validates known fields and maps stable codes to safe descriptions.
- **Add shadcn/Radix dependencies now:** deferred; no such package/component set is present, the existing local stack suffices for this authorized scope, and adding dependencies would expand license/bundle surface without need.

## Consequences

The first scan failure is addressed at the authorization boundary rather than hidden by fallback UI. Progress only exists for the command that owns it. IPC ACL failures can be distinguished from ADB errors. Users can copy useful but redacted diagnostics. The shell provides consistent overview, inventory, detection, settings, and planned-module surfaces with persistent presentation preferences and transient device data.

Automated tests and a rebuilt executable cannot replace owner visual acceptance or live device scan checks. Smart/Quick/Deep remain subject to the existing fixed resource budgets. This ADR does not claim detection accuracy, approve Phase 6, authorize merge, or permit Phase 7.

## References

- [Architecture](../ARCHITECTURE.md)
- [Threat detection](../DETECTION.md)
- [Threat model](../THREAT_MODEL.md)
- [Requirements](../REQUIREMENTS.md)
- [Design system](../DESIGN_SYSTEM.md)
- [Testing](../TESTING.md)
