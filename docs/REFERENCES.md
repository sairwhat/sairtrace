# Technical references

Official references checked or identified on 2026-12-04. Recheck version-specific behavior during implementation; links are not evidence that SairTrace itself has been tested.

- [Android Debug Bridge](https://developer.android.com/tools/adb) — device authorization, targeting, shell/package manager operations.
- [Android 13 PackageManagerShellCommand source](https://android.googlesource.com/platform/frameworks/base/%2B/android-13.0.0_r24/services/core/java/com/android/server/pm/PackageManagerShellCommand.java) — Android 13 `pm list packages`, `list users`, and `query-activities` options and output generation.
- [Android permissions guide](https://android.googlesource.com/platform/frameworks/base/%2B/android13-release/core/java/android/permission/Permissions.md) — runtime permission concepts and per-user grant behavior.
- [Android 13 Settings constants](https://android.googlesource.com/platform/frameworks/base/%2B/android-13.0.0_r24/core/java/android/provider/Settings.java) — profile-scoped secure settings including enabled accessibility services, enabled notification listeners and always-on VPN configuration.
- [Android 13 AppOpsService source](https://android.googlesource.com/platform/frameworks/base/%2B/android-13.0.0_r24/services/core/java/com/android/server/appop/AppOpsService.java) — read-only AppOps `get` shell interface and package/user targeting.
- [Android 13 DevicePolicyManagerService source](https://android.googlesource.com/platform/frameworks/base/%2B/android-13.0.0_r24/services/devicepolicy/java/com/android/server/devicepolicy/DevicePolicyManagerService.java) — per-user enabled-admin dump sections.
- [Android 13 DeviceIdleController source](https://android.googlesource.com/platform/frameworks/base/%2B/android-13.0.0_r24/services/core/java/com/android/server/DeviceIdleController.java) — device-idle and power-save whitelist state; output is device-wide evidence.
- [AppOpsManager API](https://developer.android.com/reference/android/app/AppOpsManager) and [DevicePolicyManager API](https://developer.android.com/reference/android/app/admin/DevicePolicyManager) — AppOps and device-policy concepts; SairTrace currently uses only its fixed shell read probes.
- [Android package visibility filtering](https://developer.android.com/training/package-visibility) and [PackageManager API](https://developer.android.com/reference/android/content/pm/PackageManager) — visibility caveats and package-manager intent query semantics.
- [Android ADB command-line source](https://android.googlesource.com/platform/packages/modules/adb/+/refs/heads/main/client/commandline.cpp) — current `-s` serial and `-t` transport-ID argument parsing.
- [Android command-line tools](https://developer.android.com/tools) — SDK tool roles and acquisition.
- [Android SDK Platform-Tools release notes](https://developer.android.com/tools/releases/platform-tools) — official Platform-Tools acquisition through SDK Manager or `sdkmanager`.
- [Android SDK Manager](https://developer.android.com/tools/sdkmanager) — official SDK package installation and license flow.
- [Android dumpsys](https://developer.android.com/tools/dumpsys) — system diagnostics; availability/output can differ.
- [AAPT2](https://developer.android.com/tools/aapt2) — Android resource tooling.
- [AAPT2 dump syntax and resource-value options](https://developer.android.com/tools/aapt2) — `dump resources` includes values by default; `--no-values` suppresses them. The installed 2.20-13193326 `xmltree` help accepts `--file <resource>` before the APK path.
- [AOSP AAPT2 resource dump implementation](https://android.googlesource.com/platform/frameworks/base/%2B/main/tools/aapt2/Debug.cpp) — resource IDs/names and configuration/value text emitted by `dump resources`.
- [apksigner](https://developer.android.com/tools/apksigner) — APK signature verification.
- [Android Studio / SDK terms](https://developer.android.com/studio) — review actual terms of distributed artifacts; not a redistribution clearance.
- [Tauri security](https://v2.tauri.app/security/) and [capabilities](https://v2.tauri.app/security/capabilities/) — WebView/native trust boundary.
- [Tauri external binaries](https://v2.tauri.app/develop/sidecar/) — sidecar mechanism, not license authorization.
- [Tauri updater](https://v2.tauri.app/plugin/updater/) — signed updates and static release metadata.
- [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) — platform build prerequisites; verify before setup.
