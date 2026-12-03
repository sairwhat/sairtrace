# Compatibility

On 2026-12-04, Phase 2 completed a read-only USB smoke on one owner-authorized Samsung Galaxy A71 (SM-A715F, product `a71nsxx`, codename `a71`) running Android 13/API 33. The development host's Android SDK Platform-Tools 37.0.3-16887417 executable had a valid Windows Authenticode signature from Google LLC. With `ANDROID_SDK_ROOT` scoped to the app process, the desktop app discovered the device, required explicit authorization and selection, and displayed manufacturer, model, Android release and API level matching fixed-property reads. The serial and ephemeral transport IDs were not recorded. With the device selected, unplugging it caused the app to clear selection and metadata after one six-second polling interval. Reconnecting caused the still-running app to rediscover the ready device, while authorization remained off and no previous selection or metadata returned; the transport session changed.

This is a single host/device smoke, not a supported compatibility claim. SairTrace validates the ADB path and version banner but does not cryptographically authenticate the executable or companion DLLs; the signature check above was manual. Other OEMs, Android versions, clean installations, host drivers, emulators, multi-device hardware, and ADB-server mismatch behavior remain unverified on real systems. Phase 2 state/parser tests cover simulated unauthorized, offline, multiple-device and session-change responses.

Phase 0/1 host build, startup and native window resizing were verified on the development Windows x64 machine only (MSVC 19.52.37029, Windows SDK 10.0.26100.0, WebView2 Runtime 159.0.4402.36). Phase 2's native debug build and visible app smoke also ran on this host. The window is configured at 1180×760 with 720×480 minimum logical dimensions; the resize smoke used the installed WebView2 runtime. This does not establish clean-machine compatibility or a supported Windows version. Windows-first and cross-platform design remain proposed, not declared support. Select minimum OS/API versions after wider environment and device evaluation. Do not equate Android API level with OEM behavior.

## Proposed validation matrix

| Area | Cases to validate | Evidence |
| --- | --- | --- |
| Host | Owner's Windows machine; clean supported Windows installation; x64 first candidate; ARM64, Linux/macOS later | Not tested |
| Transport | USB authorized/unauthorized/offline, reconnect/session-ID change, multiple devices, missing driver, emulator, ADB server mismatch | Authorized USB discovery, disconnect invalidation and automatic rediscovery without stale selection verified on one Samsung device; simulated state/parser/session tests pass; emulator, driver and multiple-device hardware cases pending |
| Android | Several API levels across intended support range, at least AOSP emulator and available OEM devices | Samsung Galaxy A71, Android 13/API 33 only; other devices and versions not tested |
| Profiles | Primary user, secondary user, work profile, restricted/managed user; explicit user addressing | The Rust service enumerated one primary profile on the Galaxy A71; other profile kinds remain untested |
| Inventory | Third-party, system, updated system, disabled, no-launcher, split APK, unreadable APK | Rust service read-only smoke returned 475 packages with system, updated-system, third-party, enabled-state and launcher observations. Owner manually verified and accepted the native inventory interface on 2026-12-04; split APK/resource behavior is Phase 4 verification. |
| Trace | Foreground activity, overlay, competing activity, OEM-limited logs, no observable event | Not tested |
| Remediation | Disposable third-party fixture, system/role/policy denial, stale target, interrupted operation | Not tested |

Capability probes determine what is observable and supported per session. A successful listing does not imply access to permissions, logs, APK resources or mutations. Unknown/unsupported states remain visible. ADB authorization and device ownership are distinct; ask operator to confirm authorization to manage.

For each test record host OS/arch, ADB/tool versions, Android API and OEM/model (redacted if necessary), user type, feature, date, outcome, fixture/test reference and limitation. Never store device serials, user data or raw logs in repository. Wireless ADB is later; use official pairing where supported, never open an unauthenticated network endpoint.

Phase 2's minimum real-device smoke and a host-specific runtime baseline were completed on 2026-12-04. The broader validation matrix remains open. Record only redacted device model/API, authorization, explicit selection, requested metadata, and connection outcomes. Do not infer compatibility beyond this one device or from simulated tests.

The Phase 3 native Tauri debug build passed. The owner manually verified and accepted the inventory interface on 2026-12-04. The live Rust adapter smoke verifies the core service against one real profile; see [TESTING](TESTING.md). Phase 4 resource and signer behavior remains to be verified.
