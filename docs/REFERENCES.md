# Technical references

## Phase 6D review (2026-12-06)

- [Android Gradle Plugin 9.5.0 requirements](https://developer.android.com/build/releases/agp-9-5-0-release-notes) - API 37 maximum, Gradle 9.6.0 and JDK 17 minimum/default, Build-Tools 36.0.0.
- [Android package visibility](https://developer.android.com/training/package-visibility) and [visibility declarations](https://developer.android.com/training/package-visibility/declaring) - Android 11+ query filtering and narrow visibility declarations.
- [Google Play `QUERY_ALL_PACKAGES` policy](https://support.google.com/googleplay/android-developer/answer/10158779?hl=en) - restricted broad installed-app visibility review; eligibility is not approval.
- [Gradle 9.9.3 Java compatibility](https://docs.gradle.org/9.9.3/userguide/compatibility.html) - supported Gradle runtime JDK versions, including JDK 25.
- [Gradle release checksums](https://gradle.org/release-checksums/) - official distribution and wrapper-JAR SHA-256 values.
- [CSS Viewport `zoom` specification](https://drafts.csswg.org/css-viewport/#zoom-property) - distinction between layout-aware zoom and transform scaling.
- [Microsoft `GetDpiForWindow`](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getdpiforwindow) - DPI reported for a native window according to its DPI-awareness context.

## Phase 6C evidence-collection study (reviewed 2026-12-06)

- [Android package visibility](https://developer.android.com/training/package-visibility) and [declaring package visibility](https://developer.android.com/training/package-visibility/declaring) - Android 11+ filtering, narrow queries and broad `QUERY_ALL_PACKAGES` declarations.
- [Google Play QUERY_ALL_PACKAGES policy](https://support.google.com/googleplay/android-developer/answer/10158779?hl=en) - restricted permission review context; an eligible use case is not an approval guarantee.
- [PackageInfo](https://developer.android.com/reference/android/content/pm/PackageInfo) and [ApplicationInfo](https://developer.android.com/reference/android/content/pm/ApplicationInfo) - package metadata, permission flags, labels, icons and application flags.
- [LauncherApps](https://developer.android.com/reference/android/content/pm/LauncherApps) - launcher activity queries and profile-aware `UserHandle` API surface.
- [AccessibilityManager](https://developer.android.com/reference/android/view/accessibility/AccessibilityManager) and [DevicePolicyManager](https://developer.android.com/reference/android/app/admin/DevicePolicyManager) - supported caller-context service/admin observations.
- [AppOpsManager](https://developer.android.com/reference/android/app/AppOpsManager), [NotificationManager listener access](https://developer.android.com/reference/android/app/NotificationManager#isNotificationListenerAccessGranted(android.content.ComponentName)), [PackageManager install-source access](https://developer.android.com/reference/android/content/pm/PackageManager#canRequestPackageInstalls()), [UsageStatsManager](https://developer.android.com/reference/android/app/usage/UsageStatsManager), [VpnManager](https://developer.android.com/reference/android/net/VpnManager), and [PowerManager battery exemption](https://developer.android.com/reference/android/os/PowerManager#isIgnoringBatteryOptimizations(java.lang.String)) - API-specific visibility and caller/package constraints.
- [Android App Bundle format](https://developer.android.com/guide/app-bundle/app-bundle-format) and [reduce APK size / split APK context](https://developer.android.com/topic/performance/reduce-apk-size) - APK splits and delivery format.
- [APK Signature Scheme v2](https://source.android.com/docs/security/features/apksigning/v2) - signature-block placement and whole-APK integrity requirements.
- [PKWARE ZIP APPNOTE](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT) - ZIP end records and central-directory format.
- [Android developer verification rollout](https://developer.android.com/blog/posts/android-developer-verification-rolling-out-to-all-developers-on-play-console-and-android-developer-console) - direct distribution implications; recheck before any companion release.
- [Tauri v2 configuration](https://v2.tauri.app/reference/config/) and [Microsoft WebView2 environment options](https://learn.microsoft.com/en-us/microsoft-edge/webview2/reference/win32/webview2-idl) - app-data/WebView profile configuration for local desktop diagnostics.
- [Inter Variable package metadata](https://github.com/fontsource/font-files/blob/main/fonts/variable/inter/README.md) - locally hosted font package information.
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
