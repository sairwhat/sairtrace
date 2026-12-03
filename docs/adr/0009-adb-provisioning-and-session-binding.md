# ADR 0009: User-managed ADB and session-bound device selection

- Status: Proposed implementation detail; Phase 2 authorized 2026-12-03. Owner review/acceptance pending.
- Date: 2026-12-04

## Context

Phase 2 needs ADB for read-only device discovery and metadata. The distribution plan has no legal clearance to redistribute Google SDK binaries, and the owner has not authorized accepting SDK terms on their behalf. Device commands also must remain bound to the selected device and current connection, including when several devices are attached or a device reconnects.

## Decision

Use an already installed Android SDK Platform-Tools executable. Discover only absolute `ANDROID_SDK_ROOT`, `ANDROID_HOME`, and standard platform SDK roots. Canonicalize and structurally validate the candidate, then validate its `adb version` response before use. Do not search `PATH` or the current directory, allow frontend IPC to choose an executable, or download/bundle/install/update ADB.

Expose only typed refresh, cancellation, selection, selection clearing, and metadata commands through the Tauri capability. The Rust adapter owns the serial and transport ID. It uses fixed operations (`version`, `devices -l`, and selected-device `getprop` for four fixed keys), removes target/server override environment variables, and binds metadata requests to `-s <serial> -t <transport_id>`. If stable transport identity is absent, show the connection but refuse selection. Clear selection on session/catalog change, read failure, explicit deselection, and overview teardown.

The React bridge uses the pinned `@tauri-apps/api` package (2.13.0, Apache-2.0 OR MIT metadata); the Rust adapter adds no external dependencies.

## Alternatives considered

- Bundle or download Google Platform-Tools: deferred because SDK redistribution and license obligations are unresolved.
- Search `PATH` or accept a user-supplied executable path: rejected because an unrelated executable could be invoked and the UI would create a new path-injection boundary.
- Target only by serial: rejected for metadata reads because a transport can reconnect under the same serial. Transport ID plus serial binds the selected live session.
- Accept devices without transport IDs and fall back to serial: rejected for selection because the session cannot be safely distinguished.

## Consequences

Users install Platform-Tools themselves using Android Studio SDK Manager or Android Developers downloads, then set `ANDROID_SDK_ROOT`/`ANDROID_HOME` or use the standard location. SairTrace does not accept SDK licenses. Legacy ADB output without transport IDs can be listed but not inspected. No cryptographic signature/hash check of `adb.exe` or companion DLLs is implemented; path and version checks do not prove binary authenticity. Use only official installations and complete legal/security review before packaging.

The UI exposes only a masked serial suffix for multiple-device disambiguation; the full serial stays in the adapter and is not persisted. Connection monitoring polls every five seconds only while the overview is open. A read-only USB smoke on one authorized Samsung Galaxy A71 (Android 13/API 33) verified discovery, explicit selection, and the four supported metadata fields. A direct unplug/reconnect produced zero listed devices while disconnected and a new transport session after reconnect. With a selected device, the app cleared selection and metadata after unplug; reconnect caused automatic rediscovery in the still-running app without restoring the selection. The development host's ADB executable had a valid Google LLC Authenticode signature, but SairTrace does not enforce signature verification. A host-specific runtime baseline is recorded in `docs/TESTING.md`; it is not a performance target.

## Approval reference

The owner authorized Phase 2 scope on 2026-12-03, including ADB provisioning evaluation, secure discovery/validation, typed execution, explicit device targeting, and documentation. This ADR records implementation choices for review; phase implementation is not owner-accepted until the owner explicitly approves it.
