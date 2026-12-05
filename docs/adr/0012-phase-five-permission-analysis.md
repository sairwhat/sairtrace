# ADR 0012: Read-only permission and special-access analysis

- Status: Implemented, locally/real-device verified, owner-approved and merged to `main` on 2026-12-05. Stabilization is recorded in ADR 0013.
- Date: 2026-12-05

## Context

Phase 5 needs to explain what Android reports about an application's declared permissions, explicit grants, AppOps modes, and active special access. These facts come from different sources and scopes. Android/OEM output varies, package/service visibility can be limited, some AppOps belong to a shared UID, and an absent row does not establish denial. Every operation must remain read-only, bound to the selected package/profile/device session, cancellable, and inaccessible as an arbitrary shell command through frontend IPC.

## Decision

Add permission domain contracts and the `ApplicationPermissionService` port to `sairtrace-core`. The core stays independent of Tauri and ADB. `sairtrace-adb` implements the port with closed `AdbOperation` variants and strict parsers. Phase 5 adds no Cargo or frontend package dependency.

One explicit inventory package and numeric Android user are required. The adapter freshly validates the selected ready USB/emulator session, confirms the user exists, checks the package against the session-bound inventory snapshot, executes fixed operations using both selected serial and transport ID, then revalidates the session before returning. A changed or lost session invalidates selection and discards the report. Cancellation and timeouts propagate as structured errors.

The fixed read-only probes are:

- `dumpsys package <validated-package>` for requested and install-time permissions, the selected user's runtime grant rows, and positive service/receiver declaration evidence.
- `cmd appops get --user <numeric-user> <validated-package>` for supported per-package or UID-scoped AppOps modes. `default`, `foreground`, `ask`, and unknown modes remain distinct. Missing operations remain unknown; no AppOps mode is written.
- `settings --user <numeric-user> get secure <fixed-key>` for enabled accessibility components, enabled notification listeners, and the always-on VPN provider setting. The frontend cannot choose the setting key.
- `dumpsys device_policy`, parsed only inside the selected user's enabled-admin section.
- `dumpsys deviceidle`, parsed as a device-wide power-save exemption list and explicitly labeled as device-wide evidence.

The report separates `requested`, `not requested`, and unavailable/unsupported/unknown request observations from explicit granted/denied/unknown grant observations. Special-access rows keep declared capability, active/configured state, related AppOps mode, evidence source and scope separate. Resolver-table absence is unknown because service declarations can be hidden or OEM-specific. Only explicit `granted=true/false` fields are treated as grant evidence. Missing AppOps/settings rows never become denial. When one operation returns malformed or conflicting rows, independently parsed rows and other successful operations remain available; affected values are marked unknown and the report is partial.

Package permission text is capped at 4 MiB; device-policy output at 2 MiB; device-idle output at 1 MiB; settings/AppOps use the 64 KiB control-output cap. The package-specific cap was raised from 2 MiB only after the authorized Galaxy A71 Android 13 returned a legitimate 2,413,992-byte Google Play services package dump. The new cap leaves a fixed upper bound and supports that measured response; it does not establish support for arbitrarily large output. Each child has a 5–15 second deadline and the full permission operation has a 90-second deadline. Output is treated as untrusted and is not logged or returned raw. Advanced Mode receives typed operation/outcome, response byte count when complete, byte cap, and malformed/ambiguous row counts; an over-limit process is stopped and its discarded output is not retained. Parsed profile-wide settings/admin/VPN and device-wide exemption context is cached in memory for at most 30 seconds and 2 MiB, keyed to the current device session and selected profile. Per-package permission and AppOps data are read on each request. Selection/session invalidation clears this cache.

AppOps parsing preserves separate explicit package and UID scopes. If one operation appears repeatedly within a scope with conflicting modes, only that operation is marked unknown; unrelated rows remain available and a partial-result issue is included. Unparseable rows are counted in safe diagnostics rather than returned as raw text. Some Android/OEM responses do not delimit repeated blocks clearly; conflicting rows are not assigned an invented scope. See [ADR 0013](0013-phase-five-adb-output-reliability.md) for stabilization evidence and parser behavior.

The detail interface is on-demand, cancellable, searchable and filterable. Simple Mode uses friendly names and explanations; Advanced Mode shows identifiers, states, AppOps, provenance and platform limitations. Results are discarded when device session, profile, or package changes. The UI does not assign threat scores, classify apps as malicious, or expose any mutating action.

## Alternatives considered

- Reuse the inventory's whole-device `dumpsys package` response: rejected because it is larger and couples permission parsing to broad profile/package visibility. Use one bounded package-specific dump for the selected item.
- Treat absent AppOps or resolver rows as default/denied: rejected because output omission can reflect platform defaults, filtering or visibility limits.
- Query an unscoped secure setting or dump all active admins as package-specific state: rejected because the evidence must preserve profile/device boundaries.
- Pass a command, AppOps identifier, setting key, or user-supplied shell text through IPC: rejected; only typed identifiers are accepted and operation arguments are built in the Rust adapter.
- Add permission changes or AppOps writes to the same service: rejected; Phase 5 is read-only and those actions are outside scope.
- Re-run profile-wide settings and device dumps for every package in quick succession: rejected; parsed context is briefly cached per selected session/profile, while package-specific data remains fresh.

## Consequences and limitations

- Android text output and feature support can vary by release and OEM. Malformed data becomes unknown; inaccessible and unsupported sources remain distinct.
- AppOps evidence can apply to a UID shared by more than one package. An AppOps mode does not necessarily equal a runtime permission grant.
- Package-manager resolver output may omit disabled or OEM-specific services, so an absent declaration is unknown. An enabled service list is positive active-state evidence for the selected profile.
- The always-on VPN setting establishes provider configuration only; it does not prove the tunnel is active. Device-idle allowlists are reported at device scope and may not map to one user profile.
- The cache can be up to 30 seconds old for profile-wide context; package permissions and AppOps are freshly read on each package request. Session/profile changes invalidate cached context.
- The UI presents evidence for user review only. No permission mutation, AppOps mutation, service/admin disabling, app removal, threat score or malicious-app classification is added.
- Phase 5 verification and owner acceptance are tracked in [ROADMAP](../ROADMAP.md) and [TESTING](../TESTING.md). The typed service read-only smoke passed on the authorized Galaxy A71 / Android 13 primary profile; its partial report preserved 5 unknown grant states and 2 unknown/unavailable/unsupported special-access states. This does not establish broad compatibility.

## Approval reference

The owner authorized Phase 5 on 2026-12-04 for read-only permission and special-access analysis, frontend integration, automated tests and verification on the Galaxy A71 running Android 13. Permission/AppOps changes, service/admin disabling, application removal and threat scoring were excluded from Phase 5. The owner approved Phase 5, including stabilization, on 2026-12-05 after manually verifying Chrome's available APK metadata and the Android system package; the unavailable framework-owned Chrome icon was accepted. The owner authorized merge to `main`. Phase 6 was separately authorized on 2026-12-05 under its own scope; see [ADR 0013](0013-phase-five-adb-output-reliability.md) and the Phase 6 roadmap record.
