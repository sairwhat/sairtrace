# Harmless Android detection fixtures

This isolated Android Gradle project contains nine benign application variants for controlled APK-level rule checks. The main activity displays one static sentence. Its background service is inert. The test accessibility callback discards events and cannot retrieve window content. The test device-admin receiver requests no policy capabilities. No variant contains advertising, persistence loops, network access, credential collection, data collection, or destructive behavior.

## Fixture inventory and expected results

| Variant / application ID suffix | Intended observation | Expected classification and rule |
| --- | --- | --- |
| `normalDebug` / none | Ordinary non-empty label, drawable icon, launcher | `NoConcerningFindings` only when evidence is complete; no rule. This is a benign control, not evidence that real apps are safe. |
| `blankLabelDebug` / `.blank` | Confirmed empty application label | `ReviewSuggested`, `SAIRTRACE-IDENTITY-001/v1`, only after successful extraction confirms blank text. |
| `whitespaceLabelDebug` / `.whitespace` | Confirmed whitespace-only label | `ReviewSuggested`, `SAIRTRACE-IDENTITY-001/v1`, only after successful extraction confirms the value. |
| `transparentIconDebug` / `.transparent` | Confirmed fully transparent vector icon | `ReviewSuggested`, `SAIRTRACE-IDENTITY-001/v1`, only after successful image/resource analysis confirms transparency. |
| `missingIconDebug` / `.missingicon` | No application icon attribute | `ReviewSuggested`, `SAIRTRACE-IDENTITY-001/v1`, only if extraction succeeds and confirms absence; fallback or failed extraction remains unknown. |
| `noLauncherDebug` / `.background` | No launcher activity | No finding from launcher absence alone; the package remains in inventory. |
| `sensitivePermissionDebug` / `.permission` | Declares fine-location permission | No finding from declaration alone. A later test grant is a separate observation. |
| `backgroundServiceDebug` / `.service` | Declares an inert, non-exported background service | No finding from service presence alone. |
| `combinedConcernDebug` / `.combined` | Blank label, transparent icon, location declaration, and user-enableable test accessibility/admin components | Immediately after install, the enabled access is absent, so expect only `ReviewSuggested` / `SAIRTRACE-IDENTITY-001/v1`. A synthetic high-concern combination with active accessibility plus admin evidence is covered by core test `blank_transparent_accessibility_admin`; it is not the default APK result. Any separate enablement would require a dedicated isolated environment and new device-action authorization. |

Unavailable extraction, malformed resources, contradictory observations, cancellation, and session changes are not installable APK states. They are modeled as sanitized core cases in [`detection-scenarios.tsv`](../../../crates/sairtrace-core/tests/fixtures/detection-scenarios.tsv). That table is also the expected-source reference for neutral/incomplete classifications.

## Toolchain and build

This project pins Android Gradle Plugin 9.5.0, compile SDK 36, and the Gradle 9.9.3 binary distribution with its published SHA-256 checksum. AGP 9.5 specifies JDK 17 and Gradle 9.6.0 as its default/minimum pair; Gradle 9.9.3 supports running on JDK 25, but this AGP/JDK 25 combination has not been fixture-build tested. This host has Temurin JDK 25.0.5, the cached Gradle 9.9.3 distribution, Platform-Tools 37.0.3, and Build-Tools 36.0.0 / AAPT2 2.20-13193326. `gradlew.bat` and the wrapper JAR were sourced from that cached official Gradle distribution; the committed wrapper JAR hash matches Gradle's published checksum. The project requires Android SDK Platform 36, which is absent from `C:\Android\platforms` on this host.

Install the missing platform yourself in Android Studio under **Settings > Android SDK > SDK Platforms > Android 16 / API 36**, then Apply and accept the SDK license in the SDK Manager. The equivalent command, from an elevated or ordinary PowerShell only if your SDK permissions allow, is:

```powershell
& 'C:\Android\cmdline-tools\bin\sdkmanager.bat' --sdk_root='C:\Android' 'platforms;android-36'
```

Review and accept the license prompts yourself. Do not install Build-Tools again; it is already present. Set `ANDROID_HOME=C:\Android` in the build shell if the SDK is not otherwise discoverable. The wrapper downloads only the pinned Gradle binary distribution on first use and validates its checksum; it avoids a global Gradle requirement.

From this directory, verify `java -version`, `adb version`, and then run the wrapper. Build the nine debug variants without installing them:

```powershell
java -version
adb version
.\gradlew.bat :app:assembleNormalDebug :app:assembleBlankLabelDebug :app:assembleWhitespaceLabelDebug :app:assembleTransparentIconDebug :app:assembleMissingIconDebug :app:assembleNoLauncherDebug :app:assembleSensitivePermissionDebug :app:assembleBackgroundServiceDebug :app:assembleCombinedConcernDebug
```

Generated APKs are under `app/build/outputs/apk/<flavor>/debug/`. Never invoke an `install*` task on the Galaxy A71 without new explicit authorization. Building does not grant special access. Do not enable accessibility or device-admin components as part of an automated test.

## Validation and cleanup

Compare each built APK with the table above using an isolated disposable emulator or a separately authorized test device. Record the APK SHA-256, emulator/API image, observed rule IDs, classification and limitations in a local test log; do not commit APKs, device identifiers, or raw device output. For every variant, verify the no-finding controls and that failed/unavailable resources do not become confirmed absence. The existing synthetic core cases cover states that cannot be encoded as an APK.

After fixture work, from this directory, remove only generated outputs and local SDK configuration:

```powershell
Remove-Item -LiteralPath .\app\build, .\.gradle -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath .\local.properties -Force -ErrorAction SilentlyContinue
```

Those paths are ignored by the fixture `.gitignore`. No fixture APK has been built or installed in the current host session. APK-level classification remains pending until Platform 36 is installed and the fixture project can be built successfully.
