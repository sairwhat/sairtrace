# ADR 0010: Batched, profile-scoped application inventory

- Status: Implemented and owner-approved 2026-12-04; merged to `main`.
- Date: 2026-12-04

## Context

Phase 3 needs read-only package identity and metadata for an explicitly selected Android profile. Launching one ADB process per package would be slow, create more cancellation/race points and amplify device-side work. Android package-manager output can be version-specific, profile-scoped and privacy-sensitive. Phase 2 already provides selected serial + current transport-session binding, typed ADB operations, bounded child execution and cancellation.

Android 13's `PackageManagerShellCommand` documents `pm list users`, `pm list packages` with `--user`, UID/installer/version-code output, and `query-activities --user`. A live read-only probe on the authorized Android 13 Galaxy A71 confirmed these commands and a batched `dumpsys package` response. The Android Developer package-visibility documentation notes that package-manager queries may be filtered. These references support the command choices but do not guarantee OEM compatibility.

## Decision

Use the independent `sairtrace-core` `ApplicationInventoryService` contract and implement it in the existing `sairtrace-adb` adapter. Parse metadata only from the active `Packages:` section of `dumpsys package`; ignore the separate `Hidden system packages:` section so factory records cannot override active records. The only package-manager operations are:

1. `pm list users` to enumerate IDs and supported profile kind; never retain profile display names.
2. `pm list packages -U -i --show-versioncode --user <numeric id>` for one batched installed-package list and user-specific UID.
3. One `dumpsys package` response for batched version names, system/update flags, per-user enabled state and install/update timestamps.
4. `cmd package query-activities --brief --components --user <numeric id> -a android.intent.action.MAIN -c android.intent.category.LAUNCHER` for package-manager launcher visibility.

Every child is explicitly pinned with the validated selected serial and current transport ID. The numeric user ID is freshly checked against the device's current profile list. No package identifier or user display name is sent as a command argument. Optional dump or launcher failure produces explicit partial/unknown fields only for expected command, timeout, size-limit or malformed-output failures; cancellation, executable validation and session/selection errors propagate. Missing per-package dump records also make the snapshot partial. The parser stops when its 4,096-record cap is reached. Malformed essential package-list output fails the request. Launcher absence is not a risk classification.

Apply hard limits of 64 profiles, 4,096 package rows, 4 MiB package-list output, 16 MiB per `dumpsys package` stream, and 2 MiB launcher output, with operation-specific deadlines (8, 20, 30 and 20 seconds respectively). Inventory executes off the UI thread and renders 100 rows per page. Revalidate the session before and after collection; return the opaque device ID/revision/user key and discard UI results when it changes.

## Alternatives considered

- Per-package `dumpsys package <package>` calls: rejected because process count and latency scale with the package count and multiply cancellation and session-race surfaces.
- Derive launcher visibility from package-name patterns or `pm list packages`: rejected because those do not establish a matching MAIN/LAUNCHER activity.
- Use a single `pm list packages` response for all fields: rejected because Android 13 does not emit all required timestamps, version names and per-user enabled overrides in that output.
- Treat no launcher entry as suspicious: rejected because valid system services, plugins and disabled apps may have no launcher activity.

## Consequences and limitations

- The adapter remains independent of Tauri; IPC only exposes two typed commands and the existing operation cancellation command.
- `dumpsys package` contains records for multiple profiles and a separate hidden factory-package section. It is bounded and transient; only active package records are parsed, only the selected profile's enabled state is mapped into returned data, and no raw dump is persisted.
- The 16 MiB dump cap covers the observed 9,901,991-byte Android 13 response on one Galaxy A71. Its active `Packages:` section contained 508 unique entries, of which 475 matched the selected-profile list. Other devices may exceed the cap and return a partial inventory.
- Android package-manager visibility, profile state and textual `dumpsys` formats can vary by Android release and OEM. Unsupported or unparseable fields remain unknown; no compatibility claim follows from this one device.
- Labels, icons, APK paths/extraction, permissions, threat scoring and all mutation operations remain outside Phase 3.

## Approval reference

The owner authorized Phase 3 on 2026-12-04 with the scope and exclusions recorded in [ROADMAP](../ROADMAP.md), then confirmed ADB was working and manually accepted the application inventory interface. The owner approved merging Phase 3 to `main` on 2026-12-04. Implementation and verification evidence are recorded in [TESTING](../TESTING.md).
