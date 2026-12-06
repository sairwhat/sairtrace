# Harmless Android detection fixtures

This isolated Android Gradle project supplies reproducible, benign app metadata scenarios for SairTrace detection evaluation. It contains no malware, advertising, persistence loop, network permission, credential access, data collection, or destructive behavior. The main activity only displays a static sentence. The background service is inert. The accessibility callback discards events and cannot retrieve window content. The device-admin receiver requests no policy capabilities.

## Scenarios

| Variant | Synthetic property | Expected interpretation |
| --- | --- | --- |
| `normalDebug` | Ordinary label, icon, launcher | No finding when complete evidence is clean |
| `blankLabelDebug` | Explicit empty manifest label | Review observation; not a malware verdict |
| `whitespaceLabelDebug` | Whitespace-only manifest label | Review observation; not a malware verdict |
| `transparentIconDebug` | Explicit fully transparent vector icon | Review observation; not a malware verdict |
| `missingIconDebug` | No application icon attribute | Review observation only after successful extraction confirms absence |
| `noLauncherDebug` | No launcher activity | Neutral on its own |
| `sensitivePermissionDebug` | Requests fine location | Declaration alone is neutral; runtime grant is separate evidence |
| `backgroundServiceDebug` | Declares an inert non-exported service | Neutral on its own |
| `combinedConcernDebug` | Blank label, transparent icon, location declaration, and explicitly user-enableable test accessibility/admin components | Combination fixture; access is not enabled by install and requires a separate manual action in an isolated test environment |

Unavailable extraction, failed parsing, contradictory observations, and session changes are represented by the synthetic, sanitized core fixture table at `crates/sairtrace-core/tests/fixtures/detection-scenarios.tsv`; they are not APK states that can be installed.

## Build and safe test use

Prerequisites: JDK 17 or later; locally installed Gradle 9.6 or later; Android SDK Platform 36; and Android SDK Build-Tools 36.0.0. This project pins Android Gradle Plugin 9.5.0 and compile SDK 36. The AGP/Gradle pairing is listed in the [official Android Gradle Plugin compatibility table](https://developer.android.com/build/releases/about-agp). No Gradle wrapper binary is included. Install the SDK packages through Android Studio SDK Manager or `sdkmanager` and accept their terms yourself; this repository does not bundle Android SDK components.

From this directory, verify the toolchain with `java -version`, `gradle --version`, and `adb version`. If the SDK is not in the standard location, set `ANDROID_HOME` to its absolute root for the build process. List generated tasks with `gradle :app:tasks --all`. Build the nine debug APK variants without installing them with:

```powershell
gradle :app:assembleNormalDebug :app:assembleBlankLabelDebug :app:assembleWhitespaceLabelDebug :app:assembleTransparentIconDebug :app:assembleMissingIconDebug :app:assembleNoLauncherDebug :app:assembleSensitivePermissionDebug :app:assembleBackgroundServiceDebug :app:assembleCombinedConcernDebug
```

The generated APKs are under `app/build/outputs/apk/<flavor>/debug/`. Do not invoke an `install*` task on a personal device. Use an isolated disposable emulator or dedicated test device; any accessibility or device-admin enablement must be a separate operator action and must be removed after the test. Building APKs does not install or enable them.

Expected rule and classification comparisons for abstract evidence are automated in the Rust core tests. APK manifests are authored to expose resource and package-manager scenarios, but this project has not been built or installed in the current environment because the Android platform SDK and Gradle executable are not installed. APK-level results are therefore pending isolated emulator/device verification. No test APK is checked in or installed on the Galaxy A71.
