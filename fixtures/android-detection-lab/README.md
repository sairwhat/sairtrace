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

The project pins Android Gradle Plugin 9.5.0 and compile SDK 36. AGP 9.5 requires Gradle 9.6 or newer according to the [official compatibility table](https://developer.android.com/build/releases/about-agp). No Gradle wrapper binary is included. Open the directory in Android Studio or use a locally installed compatible Gradle and Android platform SDK. Building the APKs does not install them. Do not install or enable any fixture on a personal device. Use an isolated emulator or dedicated test device; any accessibility or device-admin enablement must be an explicit operator action and must be removed after the test.

Expected rule and classification comparisons for abstract evidence are automated in the Rust core tests. APK manifests are authored to expose resource and package-manager scenarios, but this project has not been built or installed in the current environment because the Android platform SDK and Gradle executable are not installed. APK-level results are therefore pending isolated emulator/device verification. No test APK is checked in or installed on the Galaxy A71.
