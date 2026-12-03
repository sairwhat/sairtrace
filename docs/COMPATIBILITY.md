# Compatibility

Phase 0/1 host build, startup and native window resizing were verified on the development Windows x64 machine only (MSVC 19.52.37029, Windows SDK 10.0.26100.0, WebView2 Runtime 159.0.4402.36). The window is configured at 1180×760 with 720×480 minimum logical dimensions; the resize smoke used the installed WebView2 runtime. This does not establish a supported Windows version or clean-machine compatibility. No Android device, emulator, ADB transport or device feature has been tested. Windows-first and cross-platform design remain proposed, not declared support. Select minimum OS/API versions after environment and device evaluation. Do not equate Android API level with OEM behavior.

## Proposed validation matrix

| Area | Cases to validate | Evidence |
| --- | --- | --- |
| Host | Owner's Windows machine; clean supported Windows installation; x64 first candidate; ARM64, Linux/macOS later | Not tested |
| Transport | USB authorized/unauthorized/offline, reconnect, multiple devices, missing driver, emulator, ADB server mismatch | Not tested |
| Android | Several API levels across intended support range, at least AOSP emulator and available OEM devices | Not tested |
| Profiles | Primary user, secondary user, work profile, restricted/managed user; explicit user addressing | Not tested; mutations primary user only until reviewed |
| Inventory | Third-party, system, updated system, disabled, no-launcher, split APK, unreadable APK | Not tested |
| Trace | Foreground activity, overlay, competing activity, OEM-limited logs, no observable event | Not tested |
| Remediation | Disposable third-party fixture, system/role/policy denial, stale target, interrupted operation | Not tested |

Capability probes determine what is observable and supported per session. A successful listing does not imply access to permissions, logs, APK resources or mutations. Unknown/unsupported states remain visible. ADB authorization and device ownership are distinct; ask operator to confirm authorization to manage.

For each test record host OS/arch, ADB/tool versions, Android API and OEM/model (redacted if necessary), user type, feature, date, outcome, fixture/test reference and limitation. Never store device serials, user data or raw logs in repository. Wireless ADB is later; use official pairing where supported, never open an unauthenticated network endpoint.
