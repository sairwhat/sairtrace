# Testing strategy

## Development verification policy

Routine verification is local and incremental. Run only the checks relevant to changed code; reuse installed dependencies and build caches. Do not repeat tests, clean builds or dependency installation when the tested code and lockfiles are unchanged. Do not trigger or wait for remote CI during routine development. GitHub Actions remains available only through manual `workflow_dispatch`; pushes and pull requests must not trigger it. Run full Tauri debug builds when native integration or phase acceptance requires them. Defer routine release-profile builds and installer packaging until Phase 13. Never skip relevant security or functional verification merely to save time.

## Layers

- Rust unit tests for types, validators, rule determinism, protection policy, command construction, parser bounds and state transitions.
- Adapter integration tests with fake ADB executables, recorded synthetic output, temp DB and controlled APK fixtures; cover stdout/stderr, timeouts, process cleanup and malformed input.
- Frontend tests (proposed Vitest) for display states, keyboard interactions, stale events, consent and error handling; test IPC contracts without calling real devices.
- Real-device read-only smoke tests with consent; destructive tests on disposable emulator or dedicated fixture device only. Separate real-device checks from standard CI; never rely on a developer's personal phone for unattended tests.

## Required negative scenarios

| ID | Scenario | Expected result |
| --- | --- | --- |
| T01 | Multiple devices, changed selection, reconnect | No wrong-device action; stale handle rejected |
| T02 | Untrusted argument, control chars, hostile label/icon | Rejected or rendered safely; no shell/HTML execution |
| T03 | Missing tool, denied access, malformed output | Typed error or unknown; no fake empty/clean result |
| T04 | Huge APK/archive, traversal, symlinks, corrupt resources | Bounded processing; no extraction outside temp root |
| T05 | Blank name vs unresolved locale, transparent vs missing resource | Separate evidence states; no automatic malware label |
| T06 | Legitimate overlay/accessibility/no launcher app | Explanation with context; no automatic removal |
| T07 | Trace has competing candidates or no events | Inconclusive; no false causal attribution |
| T08 | System/role/admin/policy/unknown protection | Mutation blocked in both modes and IPC |
| T09 | Confirmation expires; version/user/state changes | Re-preview and fresh confirmation required |
| T10 | Uninstall times out, disconnects or ambiguous result | Uncertain journal; no automatic retry, read-only reconciliation |
| T11 | Disk full, DB corruption/migration failure, app crash | No unjournaled mutation; recoverable error |
| T12 | Offline session / reputation or updater disabled | No core network requests; all local functions usable |
| T13 | Export diagnostics | Redacted by default, user chooses destination; no raw logs/APKs |
| T14 | Cancel scan/trace, slow ADB, app shutdown | Bounded child/task cleanup, shared ADB server left intact |

## Fixtures and evidence

Create benign synthetic Android fixture apps for normal/blank label, hidden launcher, controlled activity launch and permissions as needed. No actual malware needed for routine tests. Use local controlled events instead of intrusive behavior. Document expected source and purpose. Keep fixtures reproducible and distinguish from real scan reports. Measure scan latency, memory, cancellation responsiveness and rule false positives using defined datasets; establish numeric targets after baseline measurements. No accuracy marketing claims without representative evaluation.

## Phase 0 verification record (2026-12-03)

Environment: Windows x64; Rustup 1.29.3; Rust/Cargo 1.100.1 stable `x86_64-pc-windows-msvc`; rustfmt and Clippy; MSVC 19.52.37029; Windows SDK 10.0.26100.0; Node.js 26.13.1; pnpm 12.23.0; WebView2 Runtime 159.0.4402.36.

| Command / check | Result |
| --- | --- |
| `pnpm install --frozen-lockfile` | Passed; lockfile current and pnpm supply-chain policy check passed (198/198 entries). |
| `cargo fmt --all -- --check` | Passed. |
| `cargo check --workspace --locked --jobs 1` | Passed. |
| `cargo clippy --workspace --all-targets --locked --jobs 1 -- -D warnings` | Passed. |
| `cargo test --workspace --locked --jobs 1` | Passed; workspace and doc-test targets ran, with zero Rust tests currently defined. |
| `pnpm check` | Passed: ESLint, TypeScript, 1 Vitest test, and Vite production build. |
| `cargo build --workspace --locked --jobs 1` | Passed (debug profile). |
| `pnpm tauri build --debug --no-bundle` | Passed; produced `target/debug/sairtrace-tauri.exe`. |
| Run `target/debug/sairtrace-tauri.exe` outside the sandbox | Process stayed alive for the 5-second startup smoke interval and was then stopped; no visual/manual UX assessment was performed. The sandbox attempt was denied with Windows error 5. |
| `pnpm tauri build --no-bundle` (release profile, one Cargo job) | Failed: rustc optimizing the Windows dependency exited after a memory allocation failure (`STATUS_STACK_BUFFER_OVERRUN`). This is recorded, not treated as a product-code failure; Phase 0 CI uses the successful debug profile. |
| Dependency license metadata audit | Passed metadata coverage: 152 frontend packages and 405 registry Cargo packages had license expressions; the 2 local Cargo crates are unpublished. No legal conclusion or project license selection. |

GitHub Actions run [47023070790](https://github.com/sairwhat/sairtrace/actions/runs/47023070790) initially failed before dependency installation: `actions/setup-node` could not find pnpm because the optional pnpm cache was configured before pnpm itself was installed. That cache configuration was removed. The Windows rerun [47023360504](https://github.com/sairwhat/sairtrace/actions/runs/47023360504) on commit `9dc860e` passed every step, including toolchain/dependency setup, Rust formatting, Clippy, Rust tests, frontend checks and the Tauri debug build. No application checks ran in the initial failed job because those steps were skipped. No ADB is installed and no emulator or real Android device was used. There is no device compatibility, scan, detection, or remediation evidence. Packaging, `pnpm tauri dev`, clean-machine install, and visual UX review were not run.

## Phase 1 verification record (2026-12-03)

Implementation commit: `0c7cbcc` on `feature/phase-1-shell-design-system`. Verification host: Windows x64, Node.js 26.13.1, pnpm 12.23.0, Rust/Cargo 1.100.1. In this PowerShell invocation `rustc` and `cargo` were not on `PATH`; the installed rustup toolchain binaries were verified at `%USERPROFILE%\.cargo\bin`. No Rust source changed in this phase.

| Command / check | Result |
| --- | --- |
| `pnpm check` | Passed: ESLint, TypeScript, 9 Vitest tests across 2 files, and Vite production build. |
| `pnpm test` after pinning `@testing-library/user-event` 14.6.14 | Passed: the same 9 tests. No application source changed between these test runs. |
| `pnpm.cmd run typecheck` after the final test-library pin | Passed (`tsc --noEmit`). The PowerShell `pnpm` shim failed to load `Split-Path`; invoking the installed `.cmd` entry point worked. |
| `pnpm tauri build --debug --no-bundle` | Passed incrementally; produced `target/debug/sairtrace-tauri.exe`. The configured window is 1180×760 with 720×480 minimum logical dimensions. |
| Native startup and resize smoke | Launched hidden; process stayed alive. Win32 resize changed outer bounds from 1196×799 to 800×560 and then 1180×760. Only the launched process was stopped. This checked window resizing, not screenshot appearance. |

The tests cover keyboard tab/Enter navigation, active-page state, mode switching, state announcements, no invented results, and explicit trace/history limitations in JSDOM. Native resizing exercised a compact and expanded window size; visual screenshot review and screen-reader testing were not performed by the implementation agent. The owner completed manual UI acceptance and approved Phase 1 on 2026-12-03. No remote CI was triggered or awaited under the manual-only workflow policy. No Rust code changed in Phase 1, so Rust checks were not repeated. The release-profile build was not rerun; its Phase 0 memory limitation remains documented. No ADB, emulator or real device was used in Phase 1.

## Initial Phase 2 verification record (before live device access)

Implementation commit: `091b2d8` on `feature/phase-2-adb-device-management`. Host: Windows x64, Rust/Cargo 1.100.1 stable MSVC, Node.js 26.13.1, pnpm 12.23.0. At the time of this initial pass, ADB and SDK environment variables were unavailable and no Android device was connected. All adapter response tests in this initial record use synthetic fixtures. The pending device/build results below were superseded by the follow-up record.

| Command / check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | Passed. |
| `cargo check --workspace --locked --jobs 1` | Passed after integration changes; core, ADB adapter, and Tauri host compile in check mode. A rerun after the Tauri debug-build memory failure could not load target metadata (`can't find crate for std` / invalid rmeta), indicating the local build cache was left unusable by the failed memory-constrained compile. |
| `cargo clippy --workspace --all-targets --locked --jobs 1 -- -D warnings` | Passed. |
| `cargo test -p sairtrace-adb --locked --jobs 1 -- --test-threads=1` | Passed; 21 tests covering path discovery, synthetic device states, multiple devices, explicit serial/transport targeting, missing identity, session changes, malformed/failed responses, partial metadata, timeout, output bounds, cancellation and environment overrides. Doc tests: 0. |
| `cargo test --workspace --locked --jobs 1 -- --test-threads=1` | Could not complete: rustc failed allocating memory while compiling the Tauri host test harness (`STATUS_STACK_BUFFER_OVERRUN`). The targeted ADB adapter tests passed separately. |
| `node node_modules/eslint/bin/eslint.js .` | Passed. |
| `node node_modules/typescript/bin/tsc --noEmit` | Passed. |
| `node node_modules/vitest/vitest.mjs run` | Passed; 15 tests across 3 files, including authorization, target selection, setup guidance, cancellation, keyboard navigation, and unavailable future-phase views. |
| `node node_modules/vite/bin/vite.js build` | Passed; production frontend assets generated. |
| `pnpm.cmd run check` | Wrapper attempt exited 134 from a Node/V8 memory allocation failure during `tsc`; the individual lint, typecheck, test and Vite build commands were then run directly and passed. |
| `pnpm.cmd tauri build --debug --no-bundle` | Not completed: Windows could not map dependency metadata because the paging file was too small (`os error 1455`). No application startup smoke was possible from this build attempt. |
| Real authorized USB smoke | Pending owner-provided device. Do not substitute simulated output for this acceptance item. |
| Performance/compatibility baseline | Pending real ADB and device access; none was fabricated. |

At the time of this initial pass, no release-profile build or installer packaging was run. No GitHub Actions workflow was triggered or awaited. The Phase 0 release-profile memory limitation remains open. Phase 2 remained unmerged and pending real-device verification and owner acceptance.

After the failed Tauri build, a later TypeScript check hit Node/V8 allocation failure and a Vitest worker could not start (`3221226505`). Those were resource failures before checks executed; the earlier direct TypeScript and 15-test runs passed. A post-build Cargo check also could not load the local target metadata. No clean build or dependency reinstall was attempted during that initial pass.

## Phase 2 follow-up verification (2026-12-04, Asia/Singapore)

Branch: `feature/phase-2-adb-device-management`. The first live-device checks were performed from `398aaca` and recorded in `33b0a4c`; the runtime measurements below used the same source after that documentation commit. Verification used the owner-authorized Samsung Galaxy A71 (SM-A715F; product `a71nsxx`; codename `a71`; Android 13/API 33). The device serial and ephemeral ADB transport IDs are intentionally omitted from this record and command output.

| Command / check | Result |
| --- | --- |
| `C:\Android\platform-tools\adb.exe version` | Passed: Android Debug Bridge 1.0.41, Platform-Tools version 37.0.3-16887417. Windows Authenticode reported a valid signature from Google LLC. This was a manual host check; SairTrace itself does not authenticate the ADB signature. |
| `adb devices -l` with serial redaction | Passed: one authorized USB device, product `a71nsxx`, model `SM_A715F`, codename `a71`. |
| Fixed-property reads pinned to selected serial and current transport | Passed: manufacturer `samsung`, model `SM-A715F`, Android release `13`, API level `33`. Only the four documented `ro.*` properties were read. |
| Physical USB disconnect/reconnect | Passed at the ADB discovery layer: while unplugged, zero device transports were listed; after reconnect, the same authorized device returned under a new transport session. Serial and transport IDs were not retained. |
| Tauri desktop device panel | Passed: launched the actual Windows app with process-scoped `ANDROID_SDK_ROOT=C:\Android`; it discovered ADB 37.0.3-16887417, showed the ready device with a masked identity hint, required explicit owner authorization and selection, and displayed the four expected metadata fields. No device mutations or arbitrary shell command was invoked. |
| Selected-device UI disconnect monitor and recovery | Passed: with the device selected, physical unplug produced zero ADB transports; after one six-second polling interval, SairTrace cleared selection and metadata and showed its no-devices status message. On reconnect, the still-running app rediscovered the ready device automatically, with authorization off and no Selected or Read metadata control. The transport session changed; the previous selection did not return. Automated adapter tests also verify disconnect/session invalidation without fallback. |
| `CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_BUILD_JOBS=1`; `cargo test --workspace --locked --jobs 1 -- --test-threads=1` | Passed: 21 ADB adapter tests and 1 Tauri host test; 22 passed, 0 failed. Core and doc-test targets also completed (0 tests). Includes simulated response parsing, explicit targeting, session invalidation, cancellation, timeout, bounded output and structured failures. |
| `ANDROID_SDK_ROOT=C:\Android`, `CARGO_PROFILE_DEV_DEBUG=0`, `CARGO_BUILD_JOBS=1`; `pnpm.cmd tauri build --debug --no-bundle` | Passed: Vite production bundle and native Windows debug executable `target/debug/sairtrace-tauri.exe` built. Cargo reported a successful dev-profile build. |

Memory investigation: the host had about 5.2 GiB free physical memory during inspection; the configured pagefile was `C:\pagefile.sys` with 16 MiB initial and 4096 MiB maximum. The earlier test-harness and Tauri metadata failures were avoided for the requested workspace tests and debug build by using one Cargo job and disabling debug symbols for those commands. No system pagefile setting was changed. Release-profile builds and installer packaging remain deferred; the Phase 0 release-profile memory limitation remains open.

The previously passing formatting, Clippy, ESLint, TypeScript and 15 frontend tests were not repeated because the relevant source and lockfiles did not change. The native build reran Vite successfully. No GitHub Actions workflow was triggered or awaited. At the time of this follow-up, Phase 2 awaited owner acceptance. The host-specific performance measurements below are a diagnostic baseline, not a compatibility or release claim.

## Phase 2 runtime and resource baseline (2026-12-04)

Host: Windows x64, debug Tauri executable, Platform-Tools 37.0.3-16887417, process-scoped `ANDROID_SDK_ROOT=C:\Android`, one authorized USB device (Samsung Galaxy A71, Android 13/API 33). Device serial and transport IDs were omitted. Values are local observations, not targets or guarantees.

| Measurement | Method | Samples and result |
| --- | --- | --- |
| Startup to native window | Stopwatch from launching the stopped app process to a visible `SairTrace` window. Three sequential launches; the app process was stopped between samples. | 412, 170.4, 130.3 ms; median **170.4 ms**. |
| Startup to rendered Overview | Same launch boundary; end when the accessibility tree exposed the Overview heading. OS and WebView2 caches remained warm. | 975.3, 910.5, 906.9 ms; median **910.5 ms**. |
| Device discovery | Five in-app Refresh devices actions; elapsed from UI invoke to the app returning to its ready device state. Process tracing observed 10 ADB child starts during the five samples (two per refresh). | 180.4, 212.1, 143.1, 213.5, 137.2 ms; median **180.4 ms**, range **137.2–213.5 ms**. |
| Metadata retrieval | Three in-app Read metadata actions. Authorization was re-confirmed and the device reselected for each sample. Timer stopped when all four metadata values were visible and the action was idle. | 606.1, 603.2, 543.7 ms; median **603.2 ms**, range **543.7–606.1 ms**. |
| Idle memory | App left on Overview with no selection. Sampled the Tauri process plus its WebView2 descendants about once per second; short-lived ADB clients excluded. | 55 samples over 60 seconds. Working set: median **396.4 MiB**, p95 **397.3 MiB**, range **395.1–397.5 MiB**. Private bytes: median **206.2 MiB**, p95 **207.1 MiB**, range **204.8–207.2 MiB**. |
| Automatic polling | WMI process start/stop trace filtered to `adb.exe` children of the SairTrace process during the same 60-second idle window. | **24** ADB starts and exits, grouped into **12** refreshes; median interval **5,024.3 ms**. Each refresh launches `adb version` and `adb devices -l`. The 180.4 ms manual refresh median is about **3.6%** of a five-second interval, a wall-time proxy for the asynchronous refresh work, not a CPU or battery measurement. |

Windows process-event timestamps were adequate for counting launches and poll cadence but inconsistent at sub-second resolution, so no ADB child lifetime or CPU-cost figure is claimed. The baseline reflects one development host and one device; it is not a supported performance target. No build or automated test was repeated for this measurement-only update.

## Phase 2 approval and follow-up debt (2026-12-04)

The owner approved the Phase 2 implementation and authorized merging it to `main` on 2026-12-04. The approval covers ADB provisioning evaluation, secure typed execution, device discovery/selection/monitoring, supported metadata, the documented simulated tests, the read-only Galaxy A71 smoke and the local debug build. It does not authorize application inventory or mutation capabilities. Phase 3 was separately authorized on 2026-12-04.

Non-blocking technical debt recorded at approval:

- Avoid repeating ADB executable validation on each polling interval.
- Investigate event-driven device discovery using `adb track-devices`.
- Investigate desktop memory consumption using release-build measurements when appropriate to the distribution work.

These items do not change the Phase 2 test results above. Release-profile builds remain deferred under the local-first verification policy.

## Phase 3 verification (2026-12-04)

Branch: `feature/phase-3-application-inventory`, implementation commit `9b5b1d5`. Checks used the documented low-memory configuration (`CARGO_BUILD_JOBS=1`, `CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_PROFILE_DEV_DEBUG=0`) and reused the existing Cargo/pnpm installations and incremental target cache.

| Command / check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | Passed. |
| `cargo clippy --workspace --all-targets --locked --jobs 1 -- -D warnings` | Passed. |
| `cargo test --workspace --locked --jobs 1 -- --test-threads=1` | Passed: 37 Rust tests (36 ADB adapter tests and 1 Tauri host test), 0 failures. Covers user/package/dump/launcher parsers, malformed and oversized responses, updated system and enabled-state mapping, typed fixed commands, cancellation, partial fields, output bounds and session invalidation. |
| `pnpm.cmd check` | Passed: ESLint, TypeScript, 20 frontend tests across 4 files and Vite production build. UI tests cover explicit selected-session requirement, filters/details, unknown/no-launcher copy, cancellation, stale response rejection and 100-row pagination. |
| Authorized ADB Android 13 command probe | Passed on the owner-authorized Galaxy A71. Commands were pinned to its selected serial and current transport ID; both identifiers were omitted from output and documentation. `pm list users` returned one profile (ID 0); profile display labels were not retained. |
| Rust inventory service live-device smoke | Passed using the application adapter against exactly one ready USB match for the owner-specified model/product. The service selected the current revision and pinned the session for profile listing and inventory. ADB 37.0.3-16887417; one primary profile; 475 packages; completeness `Complete`. Aggregate kinds: 373 system, 39 updated system, 63 third-party, 0 unknown. Version name/code, UID and both timestamps were available for all 475; installer package was available for 101 and unavailable for 374; enabled state was known for all 475. Launcher results: 85 visible, 390 not visible, 0 unknown/unsupported. No serial, transport ID or package name was printed or retained. All operations were read-only. |
| Batched package list and dump | `pm list packages -U -i --show-versioncode --user 0` returned 475 rows; all had version code, UID and installer fields. `dumpsys package` returned 119,496 lines / 9,901,991 bytes with 547 package blocks across sections. The active `Packages:` section had 508 unique entries; 475 matched the selected-profile package list. Active blocks contained 508 version-name, install-time and update-time fields; 78 contained the updated-system flag. Duplicate factory-package entries in `Hidden system packages:` were excluded. No package names or raw output were retained. |
| Launcher visibility query | `cmd package query-activities --brief --components --user 0 -a android.intent.action.MAIN -c android.intent.category.LAUNCHER` exited successfully and returned 85 component rows across 85 package IDs, all matching package-list entries. Output contained only component rows; package identifiers were not retained. A no-match result is shown only as package-manager evidence and is not a threat classification. |
| Installer-source availability | The batched package-list output included an installer field on all 475 rows. The batch `dumpsys package` response had no `installSource=` records; the UI therefore reports the package-manager installer value, and other source fields remain unavailable/unknown. |
| `pnpm.cmd tauri build --debug --no-bundle` | Passed. Vite and the incremental native Tauri debug build completed with the low-memory settings. No release profile or installer was built. |
| Native application startup and inventory UI smoke | The native Tauri debug build passed. The owner subsequently confirmed the application was open and manually ran/accepted the inventory interface on 2026-12-04. This owner acceptance completes the app-level UI check; the earlier automation limitations are retained here as historical troubleshooting evidence. |

The package dump cap is 16 MiB per stream, above the measured 9,901,991-byte response; it remains a hard limit. The adapter accepts at most 4,096 packages and 64 profiles, and the UI renders 100 rows per page. The only real-device profile exercised was the primary profile on this Galaxy A71 / Android 13 / API 33. Secondary/work profiles and other OEM/Android versions remain unverified. Package visibility and `dumpsys` text-format limitations are disclosed in the UI and ADR 0010.

No GitHub Actions workflow was triggered or awaited. No dependencies were installed or reinstalled. The app launch troubleshooting did not change tracked configuration or application code.

## Phase 3 acceptance (2026-12-04)

The owner approved Phase 3 after confirming ADB was working and manually verifying and accepting the application inventory interface. The owner authorized merging the Phase 3 branch to `main`. This approval does not include Phase 4 implementation decisions beyond the separate Phase 4 authorization recorded in [ROADMAP](ROADMAP.md). See [ADR 0010](adr/0010-phase-three-application-inventory.md) for the implementation decision and limits.

## Phase 4 implementation verification (2026-12-04)

Branch: `feature/phase-4-apk-metadata`. The owner authorized Phase 4 on 2026-12-04. Real-device service checks and the owner's manual read-only desktop UI flow are complete on the authorized Samsung Galaxy A71 running Android 13. The owner approved Phase 4 on 2026-12-04; merge commit `8ffad62` merged it into `main`.

| Command / check | Result |
| --- | --- |
| `rustup --version`, `rustc --version`, `cargo --version` | Passed: rustup 1.29.3; Rust/Cargo 1.100.1 stable MSVC. |
| `adb version` | Passed: Android Debug Bridge 1.0.41, Platform-Tools 37.0.3-16887417 at `C:\Android\platform-tools\adb.exe`. |
| `adb devices -l` | Passed: one ready authorized USB device. Serial and transport ID omitted. ADB server startup initially failed inside the restricted sandbox; the existing user ADB profile was used with supported execution escalation. No global environment or system settings were changed. |
| `C:\Android\build-tools\36.0.0\aapt2.exe version` | Passed: AAPT2 2.20-13193326, exit code 0. Build-Tools 36.0.0 is owner-installed. |
| `C:\Android\build-tools\36.0.0\apksigner.bat version` | Passed: version 0.9, exit code 0. Java native-access warnings were emitted but did not indicate command failure. SairTrace currently extracts descriptive certificate fields with `apk-info-zip`; it does not invoke APKSigner or claim signature verification. |
| Installed AAPT2 `dump resources --help` and `dump xmltree --help` | Help confirmed resource values are printed by default (`--no-values` suppresses them) and showed the installed `xmltree --file` argument order. This exposed an invalid `--values` argument; the command was corrected and an argument-order regression test added. |
| `cargo fmt --all -- --check` | Passed. |
| `$env:CARGO_BUILD_JOBS='1'; $env:CARGO_PROFILE_TEST_DEBUG='0'; $env:CARGO_PROFILE_DEV_DEBUG='0'; cargo test --workspace --offline --locked --jobs 1 -- --test-threads=1` | Passed: 60 Rust tests total — 45 ADB, 13 APK, 1 core, 1 Tauri; doc-test targets passed with zero tests. Coverage includes bounded ZIP/resource parsing, malformed inputs, icon transparency/adaptive layers/vector allowlisting, signer extraction from the attributed AOSP fixture, AAPT2 command arguments, cancellation, session invalidation, and cache behavior. |
| `$env:CARGO_BUILD_JOBS='1'; $env:CARGO_PROFILE_DEV_DEBUG='0'; cargo clippy --workspace --all-targets --offline --locked --jobs 1 -- -D warnings` | Passed. |
| `pnpm.cmd check` | Passed after the latest UI copy change: ESLint, TypeScript, 22 Vitest tests across 4 files, and Vite production build. The setup guidance now hides after metadata loads and adaptive metadata explains OEM shape masking. |
| `$env:CARGO_BUILD_JOBS='1'; $env:CARGO_PROFILE_DEV_DEBUG='0'; $env:ANDROID_SDK_ROOT='C:\Android'; $env:ANDROID_SDK_HOME=$env:USERPROFILE; pnpm.cmd tauri build --debug --no-bundle` | Passed incrementally after the UI copy change: Vite assets and native Windows Tauri debug executable built. |
| Fresh native startup | The first sandboxed `Start-Process` attempt exited with code 101 and left no process; no diagnostic output was captured. Retrying the same latest Phase 4 debug executable with supported execution escalation passed and opened a visible `SairTrace` window. The owner had completed the read-only UI flow on the immediately preceding build; the latest change only updates explanatory UI copy. |
| Temporary read-only service smoke — representative package | Passed on the selected primary profile. Default and `en-US` label observations were available; an adaptive icon rendered to PNG; manifest package identity, version code and target SDK were available; minimum SDK was unavailable; no splits were reported; three descriptive certificate entries were extracted. The temporary probe used a preferred-package/fallback selection, so the exact package is not attributed here. Serial, package identifier, label text and fingerprints were not recorded. |
| Owner-operated UI flow — Calendar | Passed: localized/default label and manifest details displayed; three APK splits were listed; icon state was missing and the package-name fallback remained available. Three descriptive signer entries were displayed. Minimum SDK was unavailable. No certificate fingerprints or device identifiers are retained in this record. |
| Owner-operated UI flow — Wallpaper services | Passed: localized label data (64 entries) and an adaptive icon preview appeared; the details correctly showed no launcher activity, without treating that as a risk finding. The owner reported that this icon appears different from the expected device icon. A reference image of the expected icon was not available, so visual identity is unresolved. The generated preview matches the icon displayed in SairTrace; this does not establish which icon Android presents in other surfaces or what OEM launcher masking would look like. |
| Larger APK/resource attempts | Several attempts returned typed `OutputLimitExceeded` or `ApkLimitExceeded` responses under the configured per-APK/AAPT2 limits. Bounds were not raised; no APK was retained. |

The positive signing-certificate fixture is the 4,134-byte AOSP `platform/tools/apksig` Apache-2.0 test artifact documented in `crates/sairtrace-apk/tests/fixtures/README.md`; it is not from the Galaxy A71. A separate temporary smoke harness used the typed ADB service and was removed after verification. Device APKs were processed in memory/short-lived temp files and were not added to the repository. Direct dependency license expressions were checked; a complete transitive notice/provenance audit remains for distribution review. No release-profile build, installer or GitHub Actions run was performed. The earlier adaptive-layer test assertion failure and `--values` command failure were corrected; the final local suite and live smokes above pass as described.

Real-device limitations: only the primary profile on one Galaxy A71 / Android 13 was exercised. Some larger APK/resource responses exceed the configured bounds. The split-installed Calendar app returned a missing icon state; this is shown neutrally with the package fallback. Wallpaper services returned an adaptive icon while having no launcher activity; its match to the owner's expected device icon remains unverified without a comparison reference. The owner approved Phase 4 on 2026-12-04. Recorded technical debt covers adaptive icon fidelity, larger APK/resource limits, cryptographic APK signature verification, and distinguishing missing resources from extraction failures. No SDK terms were accepted by SairTrace, and ADB/AAPT2 are not bundled or downloaded by the app.

## Phase 5 permission analysis verification (2026-12-05)

Branch: `feature/phase-5-permission-analysis`; implementation commit `d77ca1e`. Phase 5 was authorized on 2026-12-04 and remains unmerged pending owner approval. Rust checks used the documented process-scoped low-memory settings (`CARGO_BUILD_JOBS=1`, `CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_PROFILE_DEV_DEBUG=0`), with the existing Cargo/pnpm installations and incremental target cache.

| Command / check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | Passed. |
| `cargo clippy --workspace --all-targets --locked --offline --jobs 1 -- -D warnings` | Passed with warnings denied; the ADB crate's all-target Clippy check was rerun after the final stream-bound guard change. |
| `cargo test --workspace --locked --offline --jobs 1 -- --test-threads=1` | Passed: 73 Rust tests (58 ADB adapter, 13 APK, 1 core, 1 Tauri); zero failures. Permission coverage includes selected-profile grants, unknown grant completeness, AppOps defaults/foreground/unsupported modes, special-access parsers, malformed responses, typed read-only argument construction, profile/device scope, short profile-context cache reuse, cancellation before a probe, and transport-session invalidation. Existing APK and inventory tests also passed. |
| `pnpm.cmd check` | Passed: ESLint, TypeScript, 25 Vitest tests across 4 files, and Vite production build. Permission UI tests cover Simple Mode explanations without raw identifiers, Advanced Mode identifiers/AppOps/evidence, not-applicable fields, and stale session rejection. |
| `pnpm.cmd tauri build --debug --no-bundle` | Passed incrementally with the low-memory Cargo settings and `ANDROID_SDK_ROOT=C:\Android`; Vite and the native Windows Tauri debug executable built. No release profile or installer was built. |
| Android SDK Platform-Tools `adb version` | Passed on 2026-12-05: Android Debug Bridge 1.0.41, Platform-Tools 37.0.3-16887417. The only selected device for this smoke was the authorized Samsung Galaxy A71 / Android 13 / API 33. Serial and transport ID are omitted. |
| Read-only command probes | All exited 0 while explicitly pinned to the selected A71 serial and current transport ID. `dumpsys package <selected inventory package>` returned 98,568 bytes / 1,532 lines; `cmd appops get --user 0 <selected inventory package>` returned 315 bytes / 8 lines; profile accessibility setting returned empty/unset; notification-listener setting returned 316 bytes; always-on VPN setting returned `null`; `dumpsys device_policy` returned 24,344 bytes / 667 lines; and `dumpsys deviceidle` returned 11,692 bytes / 428 lines. Outputs were summarized in memory and raw device text was not logged or retained. |
| Typed Rust service live-device smoke | Passed read-only using `AdbDeviceService`: selected the A71's current USB session and primary profile (user 0), read the 475-package inventory, then read one selected application's permission report. The report retained device/session/profile binding, contained 26 explicit grant states and 5 unknown grants, 8 AppOps rows and 8 special-access rows (6 available states and 2 unknown/unavailable/unsupported states), and was correctly marked partial with zero probe issues. No serial, transport ID, raw device output, or package identifier was retained. No permission, AppOps, settings, service, administrator, or package state was changed. |
| Workspace/UI source review | The Rust core is independent of Tauri. The frontend exposes only typed profile/package IDs and operation cancellation; no raw command, setting key, AppOps write, executable path, or arbitrary shell interface is available. |

The real-device evidence covers only the primary profile on this Galaxy A71 / Android 13. Five grant states and two special-access states remained unknown/unavailable/unsupported; they were not interpreted as denied. Other profiles, Android versions, OEMs and host/device combinations remain unverified. Package-specific AppOps may be UID-shared, service declaration text can be incomplete, battery exemption evidence is device-wide, and an always-on VPN setting does not establish an active tunnel. The owner has not yet accepted the Phase 5 interface or authorized a merge. No GitHub Actions were triggered, no dependencies were installed or reinstalled, and no release build/installer was attempted. The transient live-smoke harness was removed after verification.

## Phase 5 stabilization and ADB compatibility sweep (2026-12-05)

Branch: `feature/phase-5-permission-analysis`; stabilization implementation commit `25ae0a8`. Phase 5 remains unapproved and unmerged; this authorized stabilization pass does not record acceptance. The sweep used ADB 1.0.41 / Platform-Tools 37.0.3, the typed `AdbDeviceService` permission API, the authorized Galaxy A71 running Android 13 / API 33, the current selected USB session, and primary profile (user 0). It made read-only requests only. The transient sweep harness was removed. No serial, transport ID, UID, raw device output, or user data was retained.

The sweep selected six representative entries by display/category: Chrome, Google Play services (large application), Calendar, Android Settings, the core Android package, and Samsung Wallpaper services. It ran once in sequence. The elapsed value is wall-clock time around each typed service request, including any profile-context probes not served from the short-lived cache. This is a six-sample diagnostic sweep, not a performance benchmark or statistical distribution. Response bytes are stdout sizes reported by completed bounded probes; over-limit probes report size unknown because the child is stopped and its partial output is discarded.

| Sample | Package permission dump | AppOps query | Typed report elapsed | Result |
| --- | ---: | ---: | ---: | --- |
| Chrome | 171,276 B of 4 MiB | 1,505 B of 64 KiB | 1,176 ms | Partial; three conflicting duplicate AppOps rows were made unknown; other parsed rows remained available. The reported Chrome response-limit error was not reproduced on this current build. |
| Google Play services | 2,413,992 B of 4 MiB | 2,216 B of 64 KiB | 684 ms | Partial; expected runtime-permission section absent, so runtime grants remain unknown; one conflicting AppOps row was made unknown. This package dump exceeded the former 2 MiB cap by 316,840 bytes. |
| Calendar | 100,126 B of 4 MiB | 325 B of 64 KiB | 430 ms | Partial due to unknown/unobservable permission or special-access state; no parser issue. |
| Android Settings | 548,317 B of 4 MiB | 658 B of 64 KiB | 508 ms | Partial due to unknown/unobservable state; no parser issue. |
| Core Android package | 662,334 B of 4 MiB | 1,720 B of 64 KiB | 489 ms | Partial; one conflicting AppOps row was made unknown; other rows remained available. |
| Samsung Wallpaper services | 32,104 B of 4 MiB | 157 B of 64 KiB | 461 ms | Partial due to unknown/unobservable state; no parser issue. |

Six of six service calls returned a report; all six retained package-permission and AppOps observations. Zero of six reports were complete because unknown permission/special-access evidence remained. Three of six had conflicting AppOps duplicate rows, and the large Google Play services response also omitted a runtime-permission section. No permission was inferred denied from these cases. Thus all six reports being partial is not a parser failure rate: independent sections parsed, while unknown evidence correctly kept completeness partial.

The former 2 MiB limit failure class was reproduced with a real, legitimate 2,413,992-byte package response before the cap was raised to 4 MiB. The exact Chrome limit error was not reproduced; the current Chrome package response is about 171 KiB and its AppOps response about 1.5 KiB. Do not assume the original report was Chrome's package dump without its former Advanced Mode operation diagnostic. The system-application format error was reproduced before the parser fix on `cmd appops get --user <user> <package>`: Android 13 repeated selected operation names in UID scope with conflicting modes (for example, foreground and allow). The old parser rejected the whole response; the updated parser preserves unrelated rows and marks the conflicting operation unknown. The sampled core Android package dump itself parsed.

The sanitized, non-contiguous real-device AppOps excerpt in `crates/sairtrace-adb/tests/fixtures/oneui-android13-appops-duplicates.txt` is covered by a regression test. Additional tests cover bracket/brace package headings, case variation, explicit package versus UID scopes, malformed row preservation, unsupported response shape, byte/parsed-result caps, timeouts/cancellation, session binding, and independent available sections after a capped response. No fixture is reported as a device scan.

| Audit measurement | Result and bound |
| --- | --- |
| A71 profile / inventory setup | 40 B `pm list users` in 161 ms (64 KiB cap); 42,029 B package list in 175 ms (4 MiB cap); 4,691 B launcher query in 107 ms (2 MiB cap); 475 packages. |
| Batched inventory package dump | 10,133,421 B in 1,260 ms (16 MiB cap), about 60.4% of the fixed cap. It succeeded in this run; larger inventories can still produce a partial inventory. |
| Profile-wide permission context | Accessibility setting 2 B; notification listeners 318 B; device policy 25,012 B (2 MiB cap); always-on VPN setting 6 B; device idle 12,135 B (1 MiB cap). All completed under their bounds. |
| APK metadata bounds after targeted measurements | The authorized A71 reports a 230,592,792-byte Chrome base and 251,701,469 bytes across its six APKs. The evidence-based transfer bounds are 256 MiB per APK and 320 MiB aggregate; ZIP/resource/image limits remain unchanged. At this earlier audit point, APK data was still buffered per file; the 2026-12-05 architecture follow-up below supersedes that behavior with bounded streaming to a private staged file. No full device APK was added to the repository. |

The inventory audit found `parse_optional_output` still collapses optional package-detail/launcher output-limit, command, and parser failures into generic unavailable issues while keeping the package list. The 16 MiB inventory dump cap has about 5.9 MiB headroom over this device's measured dump; it was not changed without more device data. Typed inventory error provenance remains technical debt. APK output limits changed only to cover the measured A71 Chrome files; archive/resource/image bounds remain unchanged. Phase 4's separate icon fidelity/extraction-state limitations remain. No raw response, identifier or certificate from the device was added as a fixture.

| Local verification | Result |
| --- | --- |
| `cargo fmt --all` and `cargo fmt --all -- --check` | Passed. |
| `cargo fmt --all -- --check` | Passed after the targeted changes. |
| `cargo test --workspace --locked --jobs 1 -- --test-threads=1` | Passed: 81 Rust tests total (65 ADB, 14 APK, 1 core, 1 Tauri); zero failures. Doc-test targets also passed. |
| `cargo clippy --workspace --all-targets --locked --jobs 1 -- -D warnings` | Passed with warnings denied. |
| `pnpm.cmd check` | Passed: ESLint, TypeScript, 30 frontend tests across 5 files, and Vite production build. |
| `pnpm.cmd tauri build --debug --no-bundle` | Passed incrementally; native Windows Tauri debug executable built using the process-scoped low-memory Cargo settings and existing dependency/build caches. |

All Rust build/test commands used `CARGO_BUILD_JOBS=1`, `CARGO_PROFILE_TEST_DEBUG=0`, and `CARGO_PROFILE_DEV_DEBUG=0`; Tauri build used the existing `C:\Android` SDK path. GitHub Actions were not triggered. Dependencies were not installed or reinstalled and no clean build was run. The earlier host-side WebView automation could not expose page content, but the owner subsequently manually confirmed Chrome's available APK metadata and the Android system package in the current desktop build. The owner accepted the unavailable framework-owned Chrome icon and approved Phase 5, including stabilization, on 2026-12-05; merge to `main` was authorized. The detailed owner report is recorded below.

## Gate report

Record exact commands, exit statuses, test counts, relevant commit, platform/tool versions, manual steps, skipped tests and blockers. A fixture pass is not a hardware pass. Release requires clean-machine setup, security review and validated supported matrix.

## Phase 5 targeted desktop error trace (2026-12-05)

Branch: `feature/phase-5-permission-analysis`. Work remained read-only on the authorized Samsung Galaxy A71 / Android 13 / API 33, primary user 0, with the current USB transport explicitly pinned. The transport identifier is redacted. The investigation was limited to Chrome, the Android framework package `android`, and Android Settings; it was not a broad compatibility sweep. No APK was fully transferred, no raw response was retained, and no device state was changed.

| Request/response | Measured result | Diagnosis |
| --- | ---: | --- |
| Chrome `dumpsys package` stdout | 171,275 B / 4 MiB | Below permission-package cap. |
| Chrome `cmd appops get --user 0` stdout | 1,499 B / 64 KiB | Below AppOps cap. |
| Chrome base APK (`pm path` followed by read-only `ls -ln`) | 230,592,792 B | Exceeded the old 64 MiB per-APK ADB and analyzer caps. A separate pinned, read-only `exec-out cat` observation consumed exactly 67,108,865 bytes (64 MiB + 1), terminated the local ADB child after 4,162 ms, and retained no APK bytes. The complete APK was not transferred. |
| Chrome base plus five split APKs | 251,701,469 B | Exceeded the old 128 MiB aggregate transfer cap. The revised 320 MiB aggregate bound covers this measured set; each individual file remains capped at 256 MiB. |
| `pm path --user 0 android` stdout | 45 B / 16 KiB | Returned the framework-res APK path. `parse_apk_paths` rejected `/system/framework/` because that safe root was absent, producing `MalformedResponse` before any APK bytes were read. |
| Android framework resource APK | 74,710,264 B | Would also have exceeded the old per-APK cap after fixing the path root; the revised 256 MiB bound covers the measured file. |
| Android Settings base APK | 101,125,060 B | Additional selected-system-package size measurement; covered by the revised per-file bound. |

The two current UI strings are consistent with the metadata action: Chrome fails on the old `ReadApk` output cap and the `android` framework package fails while parsing `ResolveApkPaths`. If the reported system application was not package `android`, its package ID/action is still needed to confirm that branch. The Chrome permission operations were measured independently and do not explain a current permission-probe limit failure. The earlier AppOps duplicate-mode issue from the Phase 5 sweep remains a separate parser regression, already covered by sanitized fixtures.

The final debug executable at `target/debug/sairtrace-tauri.exe` has SHA-256 `3DCF30DAC890F2A43F01E71E7DA5AB0C90FD1041C073D85D5E4AC8E1E112016D`. The running native process path matched that executable and its window title was `SairTrace`. The UI-level reproduction requested in this follow-up remains **unverified**. A fresh WebView2 user-data directory avoided the earlier `0x800700AA` startup error. Host-side `PrintWindow` capture showed a white webview and UI Automation exposed no page controls. A separate `pnpm.cmd tauri dev` run reached a ready Vite server and created a native window, but host-side capture again showed white content; its file watcher also reported `EBUSY` for generated/locked files while Cargo was compiling. These observations do not establish what is visible on the owner's interactive desktop, and no metadata button/IPC request was issued from either window. The Chrome limit was reproduced by a bounded read-only ADB byte observation on the pinned device transport; the framework parser failure was reproduced from its sanitized 45-byte `pm path` response. The owner still needs to confirm the visible rebuilt UI flow; no UI pass is claimed.

Targeted regression coverage: sanitized Galaxy A71 `pm list users` parsing; framework APK path acceptance with traversal rejection; bounded stdout/stderr accounting with exact observed `limit + 1` bytes; frontend IPC diagnostic validation rejects unknown operations and unsafe counts; APK cap assertions cover the measured Chrome archive. The native Tauri debug build passed. The Chrome APK was not fully read or analyzed on the device, and the rebuilt desktop UI flow remains unverified.

## Phase 5 targeted APK extraction architecture review (2026-12-05)

Branch: `feature/phase-5-permission-analysis`. This is an authorized Phase 5 stabilization follow-up; it does not record Phase 5 acceptance or authorize Phase 6. All device operations were read-only, pinned to the single ready and authorized Galaxy A71 USB session and primary profile. Serial, transport ID, APK bytes and raw device/AAPT2 output were not retained.

### Root cause and limits

The prior Chrome failure translated to the generic APK/resource safety message, but the exact bound was `MAX_RESOURCE_TABLE_ENTRIES = 20,000`. AAPT2 `dump resources` returned 3,179,945 bytes / 22,926 resource rows, under the unchanged 8 MiB output cap. The adaptive icon's requested resource rows were 13,835 and 15,166; the prior parser nevertheless scanned unrelated later rows and rejected row 20,001. The per-file APK bound (256 MiB) and aggregate transfer bound (320 MiB) were not exceeded. After the fix, Chrome's adaptive background was separately identified as framework resource `@0x0106000b`, which is not contained in Chrome's APK. The analyzer skips the resource table for that external reference and returns `IconFrameworkResourceUnavailable`; label, manifest and two descriptive signer results remain available.

Android Settings demonstrates the separate unchanged 8 MiB output cap: the resource dump was stopped after 8,388,609 bytes (8 MiB + 1). The icon preview becomes unavailable with `IconResourceOutputLimit`, while labels, manifest and three descriptive signer fields remain available. A requested resource that occurs after row 20,000 is still stopped at row 20,001 with `IconResourceScanLimit`; the cap was not raised. A measured Chrome `dump resources --no-values` run was 2,615,566 bytes / 4,912 ms but contained no `(file)` resource paths, so it cannot resolve icon assets.

Icon-scoped malformed AAPT2/resource output now maps to `IconResourceFormatUnsupported`, and a validated referenced ZIP entry that is absent/unreadable maps to `IconAssetUnavailable`; each preserves labels, manifest and signer observations. These states are distinct from `IconFrameworkResourceUnavailable`, bounded-limit warnings, and a genuinely missing icon. Cancellation and deadline/session invalidation still discard the request.

### Transfer and processing measurements

The test methodology was one Android 13 / API 33 device, selected session and user 0; `pm path --user 0` returned validated package-managed paths. The host then ran pinned `adb -s <selected> -t <current> exec-out cat <validated-path>`, counted stdout bytes into a fixed 1 MiB buffer, discarded the bytes, and recorded elapsed wall time. No test APK was written by this measurement. The typed service's own successful requests independently analyzed staged file-backed results.

| Sample | Transferred bytes | Measured time | Outcome |
| --- | ---: | ---: | --- |
| Chrome base APK | 230,592,792 B | 14,333 ms (15.34 MiB/s) | Full base archive; local analyzer later completed in 607 ms. |
| Chrome `split_config.en.apk` | 258,856 B | 113 ms (2.18 MiB/s) | Only matching language split selected for the request. |
| Chrome selected base + language split | 230,851,648 B | 14,446 ms combined stream | The six-file installed set was 251,701,469 B; ABI/density/other locale APKs were not read. |

The live typed service returned all 4/4 requests: Chrome's partial metadata in 15,892 ms, Android Settings in 14,656 ms, Calendar in 2,955 ms, and Samsung Wallpaper services in 3,679 ms. Chrome and Settings returned icon-only partial warnings; Calendar retained a neutral missing-icon result; Wallpaper services returned an adaptive icon. The service timers cover each metadata request (path lookup, selected transfers, local parsing and session validation) and are single-run samples. These figures are diagnostic observations, not a performance distribution or a guarantee for another host/device.

Memory review: the prior path retained the APK-sized ADB stdout vector and created another full-size vector for the signer parser; for Chrome that could mean at least two approximately 230.6 MB Rust buffers live during signer extraction (plus the disk staging copy). The updated production path streams through an 8 KiB read buffer, and `apk-info-zip` reads from a file-backed reader. ZIP directory, signer-block, AAPT2-output, icon-entry and generated-image bounds still apply. No process working-set/RSS benchmark was run, and AAPT2 remains an unsandboxed child process. This structural comparison is not a measured memory reduction percentage.

### Verification

| Command / check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | Passed. |
| `cargo test --workspace --locked --offline --jobs 1 -- --test-threads=1` | Passed: 90 Rust tests (69 ADB, 19 APK, 1 core, 1 Tauri); zero failures. Includes 22,926-row selective lookup, late-target bound, icon-scoped format/read warnings, streamed output cap using a smaller remaining aggregate budget, cancellation/timeout cleanup, locale-split selection, session loss, and partial-icon preservation. |
| `cargo clippy --workspace --all-targets --locked --offline --jobs 1 -- -D warnings` | Passed with warnings denied. |
| `pnpm.cmd check` | Passed: ESLint, TypeScript, 31 tests across 5 files, Vite build. The new UI regression confirms successful Chrome label/manifest details remain visible with an unavailable icon and that byte diagnostics appear only in Advanced Mode. |
| `pnpm.cmd tauri build --debug --no-bundle` | Two incremental attempts reached native linking but Windows denied removing `target/debug/sairtrace-tauri.exe`. A later process inspection found an existing SairTrace window using that exact executable. Updated native desktop/UI verification is pending that window being closed; the existing process was not terminated. |
| Remote GitHub Actions | Not triggered. Dependencies were not installed or reinstalled. |

Whole-APK retrieval remains required by the current ADB transfer and local AAPT2/ZIP/signer implementation for selected package archive metadata; inventory-supplied fields do not need a second APK copy. The implementation streams into a private staged file instead of retaining the full APK in memory, parses ZIP/signature data file-backed, and transfers only the base plus at most one required locale split. A remote range or partial-ZIP protocol is deferred pending a separately reviewed design. Phase 6 must not reuse this per-selected-package transfer for every app; any authorized bulk scan needs lazy details, aggregate bandwidth/scheduling limits, progress, cancellation and cache reuse. See [ADR 0011](adr/0011-phase-four-apk-metadata.md), [ADR 0013](adr/0013-phase-five-adb-output-reliability.md), [ARCHITECTURE](ARCHITECTURE.md) and [COMPATIBILITY](COMPATIBILITY.md).

After the final change that applies the remaining request budget during streaming, a five-package live smoke was attempted. ADB reported zero device records, so the helper stopped before selecting a device or issuing any package command. The performance table above is from the preceding successful A71 run, before this final aggregate-budget enforcement adjustment. A fresh live transfer pass remains outstanding until the explicitly authorized phone reconnects; no other device was used.

The owner subsequently reported that the Android system application works in the desktop UI but Chrome still displays “This APK set exceeds SairTrace's safe size or resource limits.” The running `target/debug/sairtrace-tauri.exe` SHA-256 is `3DCF30DAC890F2A43F01E71E7DA5AB0C90FD1041C073D85D5E4AC8E1E112016D`, matching the previously recorded executable; its last-write timestamp predates the current Rust source changes, and it remained open, preventing a fresh native rebuild. Its pre-fix resource parser scans every AAPT2 resource row and returns `ApkLimitExceeded` at row 20,001. Correlating that executable with the sanitized Chrome response identifies the exact reported bound as `MAX_RESOURCE_TABLE_ENTRIES = 20,000`: the dump contained 22,926 rows / 3,179,945 B, and the requested icon resources were at rows 13,835 and 15,166. The unchanged 8 MiB AAPT2 output cap, 256 MiB per-file APK cap and 320 MiB transfer cap were not reached for that Chrome response. The current workspace now parses only requested resources and stops once those references are resolved; the measured Chrome base plus selected locale split (230,851,648 B) is below the current transfer caps. This explains the owner's UI result without treating it as verification of the rebuilt implementation. No cap was increased in this architecture follow-up. The current code's live typed service had returned partial Chrome metadata plus three representative package results before the final aggregate-budget guard; after that guard change the device was unavailable, so the fresh five-package pass and rebuilt desktop UI confirmation remain pending.

## Phase 5 final follow-up verification (2026-12-05)

This record supersedes the pending native-build and device-pass status above. The owner reconnected the authorized Galaxy A71 (SM-A715F, product `a71nsxx`), running Android 13 / API 33. Platform-Tools 37.0.3-16887417 (ADB 1.0.41) reported one ready USB match; the service selected that session and primary profile 0. Serial and transport ID were not logged. No package bytes or raw device responses were retained.

| Package | Result | Metadata retained | Icon result / warning | Service time |
| --- | --- | --- | --- | ---: |
| `com.android.chrome` | Success, session-bound | Label, manifest version, 2 signer records | Unavailable; `IconFrameworkResourceUnavailable` | 15,895 ms |
| `com.android.settings` | Success, session-bound | Label, manifest version, 3 signer records | Unavailable; `IconResourceOutputLimit` | 14,307 ms |
| `com.google.android.calendar` | Success, session-bound | Label, manifest version, 3 signer records | Unsupported; no warning | 3,063 ms |
| `com.google.android.gms` | Success, session-bound | Label, manifest version, 2 signer records | Missing | 15,821 ms |
| `com.samsung.android.dynamiclock` | Success, session-bound | Label, manifest version, 3 signer records | Available | 3,645 ms |

All five requests returned usable package metadata; two were partial because icon extraction was unavailable. Chrome returned a label, manifest version and signer records with the framework-resource warning and did not hit `IconResourceScanLimit`. Android Settings independently returned its other fields when AAPT2 resource output reached its existing 8 MiB cap. A frontend regression test already verifies that successful label and manifest details remain displayed with an unavailable icon. Calendar's unsupported icon and Play Services' missing icon are reported as extraction states, not risk findings. The tested profile contained 475 packages. These results are one read-only run on one Android 13 / API 33 device.

The Chrome row is the latest-source metadata service result, not a fresh owner-operated click-through of the rebuilt window. It confirms the core output contract; the UI regression covers presentation. The incremental native build then passed after the still-running window was closed:

| Command / check | Result |
| --- | --- |
| `pnpm.cmd tauri build --debug --no-bundle` | Passed. Vite production build completed in 420 ms; incremental native debug build completed in 12.05 s with one Cargo job and dev/test debug symbols disabled. The rebuilt executable SHA-256 is `27A264D4E6BF2A302012DB84AB4BAC8520F40D0BC8CA103060E6EF92990FF42B`, distinct from the pre-fix binary. No release build or installer was produced. |
| `cargo test -p sairtrace-apk --lib --locked --offline --jobs 1 -- --test-threads=1` | Passed: 20 APK tests. The new RAII regression verifies that a staged APK file and directory are removed when the scoped operation returns success, an extraction error, or cancellation. |
| `cargo fmt --all -- --check` | Passed after the cleanup regression and temporary verification helper were formatted. |
| `cargo clippy -p sairtrace-apk --all-targets --locked --offline --jobs 1 -- -D warnings` | Passed after the cleanup regression was added. |
| Existing full checks | The preceding source revision passed 90 workspace Rust tests, Clippy with warnings denied, formatting, and `pnpm.cmd check` (31 frontend tests). No production frontend source changed in this follow-up; the native build reran Vite. The only committed-source addition in this final verification was the cleanup lifecycle test, so the targeted APK suite was run rather than repeating unrelated checks. |

Staging cleanup was also checked around real service calls: the host temp directory contained zero `sairtrace-apk-*` stage directories before and after the five-package pass and after a separate Chrome measurement. The Rust lifecycle regression exercises success, error and a cancelled token while a staged file exists, and confirms cleanup on scope exit.

Peak memory was sampled during a separate Chrome metadata request using the service verifier plus its newly spawned ADB client and AAPT2 process. A 100 ms process-name sampler recorded 146 samples: peak sampled working set was 53.8 MiB and peak sampled private bytes were 43.1 MiB. The persistent ADB server was excluded from the per-request sample. Host WMI process-tree enumeration is access-denied, and 100 ms polling may miss short peaks; these are approximate process measurements, not a guaranteed peak RSS for the full desktop application. The sample verifies the file-backed Rust path did not require a second APK-sized Rust buffer, but is not a comparative benchmark.

Current limitations remain: Chrome's adaptive background is framework-owned and its icon is unavailable from the selected APK; Android Settings' resource output remains capped at 8 MiB, so its icon is unavailable while other metadata survives; Calendar's icon parser reports unsupported; full selected base APK transfer is still required by the current local AAPT2/ZIP/signer architecture; remote range or partial-ZIP retrieval is not implemented; AAPT2 is not OS-sandboxed; signer fields are descriptive, not signature-trust verification; no release-profile memory measurement was performed. The owner approved Phase 5, including stabilization, on 2026-12-05 and authorized merge to `main`; Phase 6 was separately authorized the same day.

Owner acceptance (2026-12-05): Phase 5 and stabilization accepted. The owner manually verified Chrome's available APK metadata and confirmed the Android system package works. The framework-owned Chrome icon being unavailable is an accepted limitation. Merge to `main` was explicitly authorized.

## Phase 6 threat detection implementation verification (2026-12-05)

Branch: `feature/phase-6-threat-detection`; implementation commit `24bb70d`. Phase 6 implementation was explicitly authorized on 2026-12-05. This record does not record owner acceptance, authorize merge, or authorize Phase 7. All real-device operations remain read-only. Local checks used the documented process-scoped low-memory Cargo settings (`CARGO_BUILD_JOBS=1`, `CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_PROFILE_DEV_DEBUG=0`), offline dependency resolution, and the existing incremental build artifacts. GitHub Actions were not triggered; dependencies were not reinstalled; no clean build or release build was run.

| Command / check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | Passed. |
| `$env:CARGO_BUILD_JOBS='1'; $env:CARGO_PROFILE_TEST_DEBUG='0'; $env:CARGO_PROFILE_DEV_DEBUG='0'; cargo test --workspace --locked --offline --jobs 1 -- --test-threads=1` | Passed: 116 tests (70 ADB, 20 APK, 25 core, 1 Tauri); zero failures. Detection coverage includes ordinary third-party/system controls, no-launcher and identity-only neutrality, synthetic multi-indicator rules, Chrome framework-icon unavailability, metadata extraction failure, unsupported/unknown permissions, conflicting observations, package/component scope, configured VPN ambiguity, invalid install timestamps, explicit strategy budgets, aggregate transfer/staging enforcement, cancellation, and stale-session invalidation. Doc tests passed. |
| `$env:CARGO_BUILD_JOBS='1'; $env:CARGO_PROFILE_TEST_DEBUG='0'; $env:CARGO_PROFILE_DEV_DEBUG='0'; cargo clippy --workspace --all-targets --locked --offline --jobs 1 -- -D warnings` | Passed with warnings denied. |
| `pnpm.cmd check` | Passed: ESLint, TypeScript, 33 frontend tests across 6 files, and Vite production build. Detection UI/session tests cover displayed scan states and discarding reports after session changes. |
| `$env:CARGO_BUILD_JOBS='1'; $env:CARGO_PROFILE_TEST_DEBUG='0'; $env:CARGO_PROFILE_DEV_DEBUG='0'; $env:ANDROID_SDK_ROOT='C:\Android'; pnpm.cmd tauri build --debug --no-bundle` | Passed incrementally after closing the prior process that held the executable. Native Windows Tauri debug executable produced at `target/debug/sairtrace-tauri.exe`; no installer/release artifact was built. |
| Native startup / device preflight | Latest debug executable was launched visibly on the Windows host; ADB preflight showed one ready authorized Galaxy A71 session. The UI requires explicit owner confirmation and selection before reading device data. The owner-operated scan result is pending and no device scan has yet been claimed. |

The deterministic engine separates evidence collection, normalization, versioned rules, contextual assessment and finding generation. Concern, evidence confidence and coverage are separate fields. Quick/Smart/Deep scans use bounded sequential operations, aggregate APK transfer and staging quotas, explicit cancellation and selected-session validation. Smart is the default and avoids bulk APK retrieval. The exact current rule criteria and budgets are in [DETECTION](DETECTION.md) and the design rationale is in [ADR 0014](adr/0014-phase-six-threat-detection.md).

No actual Galaxy A71 scan duration, APK transfer volume, inspection coverage, partial/failure counts, findings, memory use or performance sample is recorded until the owner completes the scan in the running application and reports its summary. The native build and automated fakes are not substitutes for device/UI evidence. No detection accuracy, malware-detection rate or false-positive rate has been validated. Phase 6 remains unmerged and pending owner acceptance.

## Phase 6A stabilization, diagnostics and interface verification (2026-12-06)

Phase 6A was authorized for targeted scan IPC stabilization, structured diagnostics, Simple/Advanced and shell redesign, local preferences, and read-only Galaxy A71 checks. Phase 6 remains unapproved and unmerged. GitHub Actions were not run. The initial reported Smart Scan error was traced through the React call and Tauri boundary: progress used a global event listener without the corresponding capability grant, and `run_threat_scan` was absent from the generated command permission manifest and the default capability. As a result, the scan could fail before the ADB service/orchestrator ran, and the frontend converted the IPC rejection to a generic device-refresh message.

The correction uses a Tauri `Channel<ThreatScanProgressDto>` scoped to the typed `run_threat_scan` invocation and adds an explicit allow-only command permission. It keeps the existing selected device/profile/session revision, selection lease, cancellation token, read-only Rust scan service and resource budgets. Request JSON is typed, camelCase, and rejects unknown fields. New tests cover the permission/command registration, absence of global event listener coupling, request serialization shape, error diagnostic mapping, and frontend invocation channel.

The latest checks against the revised source used the documented single-job low-memory Cargo settings and existing incremental artifacts. No dependency reinstall, clean build, release build, installer, or GitHub Actions run was performed.

| Command / check | Result |
| --- | --- |
| `pnpm.cmd check` | Passed: ESLint, TypeScript, 43 frontend tests across 8 files, and Vite production build. Tests cover serialized Tauri error diagnostics, allowlist validation, copy sanitization, distinction between ADB permission failures and IPC ACL rejections, settings and local preference persistence, routes, scan strategies, progress channel, progress/cancel/session invalidation, and inventory diagnostics. |
| `cargo fmt --all -- --check` | Passed. |
| `$env:CARGO_BUILD_JOBS='1'; $env:CARGO_PROFILE_TEST_DEBUG='0'; $env:CARGO_PROFILE_DEV_DEBUG='0'; cargo test --workspace --locked --offline --jobs 1 -- --test-threads=1` | Passed: 119 tests (70 ADB, 20 APK, 25 core, 4 Tauri), zero failures; doc tests passed. Tauri regressions verify the scan command permission and generated manifest, typed camelCase request with unknown-field rejection, scoped progress channel (no global event listener), and structured bounded diagnostics without device data. |
| `$env:CARGO_BUILD_JOBS='1'; $env:CARGO_PROFILE_TEST_DEBUG='0'; $env:CARGO_PROFILE_DEV_DEBUG='0'; cargo clippy --workspace --all-targets --locked --offline --jobs 1 -- -D warnings` | Passed with warnings denied. |
| `$env:CARGO_BUILD_JOBS='1'; $env:CARGO_PROFILE_TEST_DEBUG='0'; $env:CARGO_PROFILE_DEV_DEBUG='0'; pnpm.cmd tauri build --debug --no-bundle --config src-tauri/tauri.phase6a.review.json` | Passed incrementally after the final frontend change. The temporary build-only config isolated the WebView2 profile under a dedicated local temp app-data root because the existing default profile reported a Windows resource/access lock during earlier launch attempts. The config was removed after build; no source/default config changes or remote-debug flags remain. Executable: `target/debug/sairtrace-tauri.exe`; SHA-256 `3F4893A691EBA50E2DC76A2CDDC263F1709BC2B9D5AFACEF7F28BDA0C0772110`. No installer/release build was produced. |
| Native startup / ADB preflight | The rebuilt executable was run in a long-lived local terminal process and remained responsive with a `SairTrace` window. ADB 1.0.41 / Platform-Tools 37.0.3-16887417 reported one authorized Galaxy A71 (`SM-A715F`; device codename `a71`); serial and transport ID were masked. Only `adb version` and `adb devices -l` were run by this preflight; the UI has not yet been used to select/confirm the phone or start a scan. |

The reported Smart Scan failure was traced through the frontend call and Tauri ACL: the previous flow first attempted to subscribe to a global progress event without an event-listening grant, and `run_threat_scan` also lacked its generated command permission and capability entry. The UI had converted the authorization failure into an unrelated generic device-refresh message. The updated command uses its typed, command-scoped `Channel`; an allow-only command permission is registered and included in the capability. This identifies the authorization boundary mismatch from source and regression tests; this turn did not claim an owner-observed failure reproduction or a successful live scan through the UI.

The native window could not be captured reliably by this host: `CopyFromScreen` failed with an invalid handle and `PrintWindow` returned only the native frame without WebView2 content. That capture limitation is not treated as evidence that the rendered app is blank. The owner must inspect the running window. Quick, Smart and Deep execution, scan cancellation/progress, inventory/APK/permission continuity inside the rebuilt window, preference persistence after restart, responsive visual acceptance, and actual Galaxy A71 scan duration/coverage/transfer/failure counts remain pending owner-operated UI verification. No Phase 6 approval, merge, or Phase 7 authorization is recorded.

## Phase 6B detection coverage, fixture, and redesign verification (2026-12-06)

Phase 6B was authorized on 2026-12-06 after the owner rejected the Phase 6A scan coverage and UI. The primary implementation is commit `00fa4dd` on `feature/phase-6-threat-detection`; this verification does not record Phase 6 acceptance, authorize a merge, or authorize Phase 7. Device operations below were read-only, pinned to the explicitly selected Galaxy A71 Android 13 / API 33 session and primary profile 0. Device serials, transport IDs, package IDs selected by the rotating sampler, APK data, and raw device responses are not retained here.

### Real-device scan results

The verifier in `crates/sairtrace-adb/examples/phase6_device_scan.rs` selected the unique ready USB Galaxy A71, validated model and Android metadata, selected user 0, acquired the scan-selection lease, and invoked the production core `run_scan` orchestration through the ADB adapter. It prints aggregate-only results. It does **not** invoke the Tauri IPC or the native desktop controls, so these runs validate the real device/core path but do not satisfy the requested native-UI scan or owner acceptance. Candidate rotation, valid cache entries, and device response sizes vary between runs; Smart and Deep were therefore each repeated once to make observed variability visible.

| Strategy / run | Apps | Permission inspections | APK metadata attempts | Transfer | Peak staged APK bytes | Duration | Partial apps | Failed sections | Skipped sections | Not inspected | Findings |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Quick | 475 | 0 | 0 | 0 B | 0 B | 2,100 ms | 0 | 0 | 950 | 475 | 0 |
| Smart 1 | 475 | 12 | 4 (0 triage, 4 sample) | 215,585,034 B | 87,932,167 B | 26,614 ms | 12 | 0 | 934 | 459 | 0 |
| Smart 2 | 475 | 12 | 3 (0 triage, 3 sample) | 268,435,456 B (256 MiB cap) | 119,938,941 B | 28,901 ms | 12 | 2 | 935 | 461 | 0 |
| Deep 1 | 475 | 48 | 9 (0 triage, 9 sample) | 805,306,368 B (768 MiB cap) | 165,775,925 B | 89,032 ms | 48 | 4 | 893 | 418 | 0 |
| Deep 2 | 475 | 48 | 12 (0 triage, 12 sample) | 744,927,711 B | 268,435,456 B (256 MiB) | 92,064 ms | 49 | 1 | 890 | 415 | 1 |

“Skipped sections” counts the permission and APK-metadata detail slots (`475 × 2`); it is not the inventory count. “Not inspected” means both detail sections were skipped. Application-level partial and failed counts can overlap because a package may have one partial section and another failed section. The per-package rotating metadata candidates in these runs landed in the sample lane; no candidate qualified for the capability-triage lane. The scheduler keeps that lane available, while the independent sample prevents applications from being permanently excluded by lack of an initial permission combination.

Quick produced no detail evidence and correctly reported all 475 applications as not inspected; scan completion is not coverage. The first Smart run returned four metadata successes and the second hit the unchanged aggregate transfer ceiling after three attempts. It had two `ApkLimitExceeded` sections. Neither Smart run produced a finding. Deep 1 reached its unchanged 768 MiB aggregate transfer ceiling with four failed sections; that run did not preserve per-section error codes, which is an instrumentation limitation. Deep 2 produced one `SAIRTRACE-IDENTITY-001/v1` low-level identity-review observation from confirmed blank/transparent resource evidence; it is not a malware verdict. One metadata section reached the existing 256 MiB per-response safety limit. Its other successful and partial sections remained available. No threshold or resource limit was lowered or raised for these results.

The scan process also recorded its peak staged-APK bytes. In a separate 200 ms sampler during Smart 2, the aggregate-only Rust verifier process reached 24,084,480 B sampled working set and 19,034,112 B sampled private bytes. This excludes ADB/AAPT2 child processes and is not a measurement of the SairTrace desktop application's memory or a guaranteed peak. A 200 ms sample can miss short peaks. Scan duration and byte totals are one-device observations, not performance distributions.

### Fixtures and automated verification

`crates/sairtrace-core/tests/fixtures/detection-scenarios.tsv` contains 16 deterministic benign, neutral, incomplete, conflicting, and synthetic-concern scenarios. Core tests assert stable rules and classifications, including that one identity condition, sideload status, a sensitive requested permission, missing launcher activity, system status, and failed/unavailable resource extraction alone do not become malware findings. The separate `fixtures/android-detection-lab` is source-only and benign; its build variants represent blank/whitespace labels, transparent/missing icons, no launcher, a sensitive declaration, passive background service, and combined evidence. It was not installed on the personal phone. This host has no Android platform SDK under `C:\Android\platforms` and no Gradle executable; SDK package enumeration also encountered a locked host SDK-manager state. The XML sources were parsed successfully (14 files). APK-level behavior of these variants remains unverified and requires an isolated emulator or dedicated test device.

| Command / check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | Passed. |
| `$env:CARGO_BUILD_JOBS='1'; $env:CARGO_PROFILE_TEST_DEBUG='0'; $env:CARGO_PROFILE_DEV_DEBUG='0'; cargo test --workspace --locked --offline --jobs 1 -- --test-threads=1` | Passed: 124 workspace tests (70 ADB, 20 APK, 30 core, 4 Tauri), zero failures; doc tests passed. Includes the 16 data-driven synthetic detection cases, lane selection and rotation, incomplete evidence, and existing session/cancellation/resource-limit regressions. |
| `$env:CARGO_BUILD_JOBS='1'; $env:CARGO_PROFILE_TEST_DEBUG='0'; $env:CARGO_PROFILE_DEV_DEBUG='0'; cargo clippy --workspace --all-targets --locked --offline --jobs 1 -- -D warnings` | Passed with warnings denied. |
| `pnpm.cmd check` | Passed after the final workstation stylesheet change: ESLint, TypeScript, 43 frontend tests across 8 files, and Vite production build (2,294 modules). |
| `pnpm.cmd tauri build --debug --no-bundle --config <temporary-app-data-override>` | Passed incrementally after the final UI/source changes using the documented low-memory settings. Latest debug executable SHA-256: `2B6E954F78B05A7A8CC9C94822B166DC453E3942C6722B8C7CD35F533671DAAB`. The temporary configuration put WebView2 data under a unique `%TEMP%` directory to avoid the pre-existing profile lock; configuration files were removed. No release build or installer was produced. |
| Native window / visual attempt | The latest executable started and its native window remained responsive. `CopyFromScreen` returned an invalid-handle error; `PrintWindow` produced a 1000×562 black image without inspectable WebView content. Windows UI Automation exposed only the native window, not page controls. A process-scoped WebView2 remote-debugging argument with a fresh temporary profile produced no local debugging endpoint. These host limitations prevented this agent from verifying the rendered Light and Dark pages or starting a scan through the actual native UI. No screenshot is presented as visual evidence. |
| GitHub Actions / dependency installation | Not run. Existing dependencies and incremental artifacts were reused. |

### Theme and UI checks

The revised workspace uses local semantic Light/Dark/System tokens, a bounded master-detail inventory table, a separate scan workspace, Radix Select/Tabs, local Button/Badge/Input primitives, and Lucide icons. A source-level contrast calculation across the three text tokens (`ink`, `ink-soft`, `ink-muted`) and canvas/surface/surface-raised/surface-muted tokens produced a minimum ratio of 4.73:1 in Light and 6.09:1 in Dark. The calculation checks authored hex token pairs only; it does not establish rendered contrast for every component or replace visual review. The frontend theme preference tests and production build passed, but rendered spacing, focus order, responsive layout, Simple/Advanced differences, and both themes still require owner review because this host could not capture WebView content.

The Android fixture project remains unbuilt, the real-device evidence is sampled rather than exhaustive, and no detection accuracy or false-positive rate has been validated. The native desktop scan path, Light/Dark visual acceptance, and Phase 6 owner acceptance remain pending. Phase 6 is not merged; Phase 7 remains unauthorized.

## Phase 6C frontend rebuild and feasibility verification (2026-12-06)

Phase 6C was authorized on 2026-12-06 on `feature/phase-6-threat-detection`. This record covers implementation and local verification only. Phase 6 remains unapproved and unmerged; Phase 7 is not authorized. No new device commands or device mutations were run for this subphase. The browser preview contains synthetic fixture data only and is separate from the production entry.

### Frontend checks

| Check | Result |
| --- | --- |
| `pnpm.cmd check` | Passed on the final product source: ESLint, TypeScript, 45 frontend tests across 9 files, and the production Vite build (2,293 modules; CSS 53.90 kB, JavaScript 421.31 kB / 130.38 kB gzip). The frontend tests cover shell, inventory Radix selectors, scan states and session behavior. |
| `pnpm.cmd run ui:preview:build` | Passed after preview changes: 2,209 modules; preview JavaScript 254.02 kB / 77.79 kB gzip. Output is `preview-dist/`, ignored by Git. |
| Production preview-marker check | Passed: searched generated `dist/` for `org.example.*`, `Development preview`, `synthetic fixture data`, and `Preview scenarios`; no matches. |
| Browser preview server | Returned HTTP 200 at `http://127.0.0.1:1421/`; it binds only to loopback. This confirms the dev server responds, not full rendered-state visual acceptance. |
| GitHub Actions / dependency reinstall | Not run. Existing installed dependencies and incremental artifacts were reused. |

### Native desktop smoke

The incremental build command was `pnpm.cmd tauri build --debug --no-bundle`, with process-scoped `CARGO_BUILD_JOBS=1`, `CARGO_PROFILE_TEST_DEBUG=0`, and `CARGO_PROFILE_DEV_DEBUG=0`. It passed and built `target/debug/sairtrace-tauri.exe`. Final executable SHA-256: `E9848015865DED94E3950AED88668B77737ACA9256A994865D8AAB93A1B59DAB`. No release build or installer packaging was performed.

The first launch using the default WebView2 profile exited with code 101 and `HRESULT(0x800700AA): The requested resource is in use.` Launching the same rebuilt executable with process-scoped `WEBVIEW2_USER_DATA_FOLDER` pointing to a dedicated temporary profile succeeded: the window title was `SairTrace`, its native handle was nonzero, and Windows reported the process responding after seven seconds. The application is left open for owner review. This verifies native startup only; this agent did not operate the UI, start a UI scan, test device controls, or claim visual acceptance.

### Rendered visual review limits

No final rendered screenshot is available from this host. Earlier capture attempts could not inspect WebView2: `CopyFromScreen` returned an invalid-handle error, `PrintWindow` returned a black WebView image, UI Automation exposed the native window but no page controls, Firefox headless failed to launch a tab subprocess, and Edge headless exited without a screenshot. These are host capture limitations, not evidence that the interface rendered blank. The final native window is open for owner-operated review; Dark, Light, System, responsive layout, keyboard flow, inventory/details, scan progress and result states still need visual acceptance. The browser preview provides synthetic state controls but is not a substitute for native IPC verification.

### Evidence-collection and fixtures

The architecture comparison and recommendation are in [PHASE-6C-EVIDENCE-ARCHITECTURE](PHASE-6C-EVIDENCE-ARCHITECTURE.md). The 475-package / 12 permission / 3 APK-attempt / 256 MiB / 28.4-second latest Smart result is the owner's prior report, not a scan repeated for Phase 6C. Prior direct service runs and inventory timings are separately labeled in that report. No APKs were fetched during this feasibility work, and no accuracy or malware-detection claim is made.

The benign Android fixture project remains source-only and was neither built nor installed. This host still lacks the Android platform SDK and compatible Gradle executable. The updated fixture README records JDK 17+, Gradle 9.6+, Android Platform 36, Build-Tools 36.0.0, and the nine generated `assemble*Debug` tasks. APK-level verification remains pending an isolated emulator or dedicated test device; the Galaxy A71 was not used for fixture installation.

Owner visual review remains pending. The hybrid companion direction is proposed only. No companion, companion protocol, selective APK range collector, architecture replacement, or Phase 7 implementation is authorized by this work.

## Phase 6D readability, scan fairness, architecture review, and fixture preparation (2026-12-06)

Phase 6D was authorized on the existing `feature/phase-6-threat-detection` branch. The owner accepted the Phase 6C visual direction as the baseline, but has not accepted Phase 6D or Phase 6. This verification adds adjustable interface scale and scan-result/coverage presentation, performs a bounded read-only size preflight for selected APK metadata candidates, records the architecture feasibility review, and prepares the benign fixture project. It does not merge Phase 6 or authorize Phase 7. No GitHub Actions run, dependency reinstall, release build, installer, fixture installation, or device mutation was performed.

### Local checks and native startup

| Command / check | Result |
| --- | --- |
| `pnpm.cmd check` | Passed: ESLint, TypeScript, 52 frontend tests across 9 files, and Vite production build (2,293 modules; CSS 67.32 kB, JavaScript 425.50 kB / 131.25 kB gzip). This includes scale preference persistence, scan coverage/result presentation, navigation to a selected package, and targeted inventory selection. |
| `cargo fmt --all -- --check` | Passed. |
| `$env:CARGO_BUILD_JOBS='1'; $env:CARGO_PROFILE_TEST_DEBUG='0'; cargo test --workspace --locked --offline --jobs 1 -- --test-threads=1` | Passed on final Rust sources: 128 tests (73 ADB, 20 APK, 31 core, 4 Tauri), zero failures; doc tests passed. Includes bounded and session-pinned size preflight, malformed size output, oversized candidate deferral, scan budget fairness and existing cancellation/session/resource-limit tests. |
| `$env:CARGO_BUILD_JOBS='1'; $env:CARGO_PROFILE_TEST_DEBUG='0'; $env:CARGO_PROFILE_DEV_DEBUG='0'; cargo clippy --workspace --all-targets --locked --offline --jobs 1 -- -D warnings` | Passed with warnings denied. |
| `pnpm.cmd tauri build --debug --no-bundle` | Passed incrementally with one Cargo build job and debug symbols disabled for dev/test. SHA-256 of `target/debug/sairtrace-tauri.exe`: `A6A5CA2C677F84F1E9FDF3314B2FE98FF7805391EDD7A728A0016D94F64CA2BA`. No release profile or installer was built. |
| Native process startup | The rebuilt executable launched visibly and remained responsive (`SairTrace`, PID 2428 at observation). The process is still running. The host did not expose WebView2 page controls or reliable rendered-page screenshots; native startup does not verify the UI-started scan or visual behavior. |

### Read-only Galaxy A71 Smart Scan observation

The run used the authorized Galaxy A71 on Android 13/API 33, primary profile 0. The service checked the selected model/session and revalidated the transport session after scanning. Device serial, ephemeral transport ID, package sample, APK content and raw device output were not retained. This was a direct Rust core/ADB service invocation; it was not started or visually checked through native UI controls.

| Measurement | Observed result |
| --- | ---: |
| Inventory applications | 475 |
| Permission inspections | 12 |
| APK size estimates | 4 |
| Candidates deferred before APK transfer | 3 |
| APK bytes transferred | 17,866,694 B |
| Peak staged APK bytes | 17,866,694 B (staging, not process memory) |
| Duration | 12,090 ms |
| Failed sections | 0 |
| Skipped detail sections | 937 |
| Applications with neither permission nor metadata detail inspected | 462 |
| Findings | 0 |

The run completed with partial coverage; zero findings is not a safety conclusion. No peak process-memory measurement was collected. A previous direct-service sample transferred 173,745,729 bytes in 24,171 ms across four metadata inspections, but rotating candidates and cache state differed, so those observations are not a controlled before/after performance comparison. The owner-reported prior Smart Scan that exhausted 256 MiB in one APK attempt was the motivating report, not a reproduced native UI failure in this subphase.

The preflight uses `stat -c %s` on selected base and, where needed, one locale split, with a 4 KiB output bound, five-second timeout, strict positive-decimal parsing, profile/session binding and cancellation. The existing transfer, per-APK, staging, time and aggregate budgets were not raised. Four metadata candidates were assigned fixed equal shares; three larger candidates were deferred before archive reads. Estimate/transfer TOCTOU remains bounded by the existing streaming limits. This Android 13 observation does not establish support for other OEM `stat` variants.

### Architecture feasibility and fixtures

The updated feasibility study compares optimized ADB, selective resource access, an optional Android companion, and a hybrid with ADB fallback. The hybrid is a proposal, not an approved architecture decision. No companion, helper protocol, new device permission, selective remote reader or architecture replacement was implemented. ADB remains authoritative. The current estimate operation adds up to four/twelve small ADB control processes for Smart/Deep and does not reuse those reservations after a cache hit or deferral; the resulting unused transfer allowance is an explicit fairness trade-off. Batch estimates and profile/session read reuse remain open optimization work.

The benign fixture project now includes a Windows Gradle Wrapper pinned to Gradle 9.9.3 and its published distribution checksum. Its wrapper JAR checksum was verified against the publisher's checksum. The host has JDK 25.0.5 and Build-Tools 36.0.0/AAPT2, but lacks Android Platform 36. The cached Gradle 9.9.3 executable failed before project configuration with `Could not initialize native services` / `Failed to load native library 'native-platform.dll' for Windows 11 amd64`. The wrapper was not run, no SDK component or license was installed/accepted, and no fixture APK was built or installed. Fixture APK validation remains pending both Platform 36 and a working Gradle native-service runtime, followed by an isolated emulator or separately authorized test device.

Phase 6D visual review of scale levels, Windows DPI combinations, themes, result expansion, targeted package routing and native UI-started scan remains with the owner. Phase 6D and Phase 6 acceptance remain pending; the branch is unmerged and Phase 7 is unauthorized.

## Phase 6D Android 10 / Huawei compatibility verification (2026-12-06)

This targeted stabilization was authorized on the existing `feature/phase-6-threat-detection` branch after the owner reported an inventory failure and unexpected device deselection on a Huawei JEF-NX9, Android 10/API 29, user 0. Implementation commit: `2a43c23`. All device commands were read-only and pinned to the newly authorized Huawei transport after authorization was re-established. The device serial and transport identifier were excluded from logs and this record. The Samsung Galaxy A71/Android 13 remains the separate reference device; no claims are extended to untested versions or OEMs.

### Reproduction and root cause

The typed inventory request first ran `pm list packages -U -i --show-versioncode --user 0`. The command exited 255 after 786 stdout bytes and 1,257 stderr bytes (combined bounded diagnostics; raw output was not retained). Sanitized stderr identified a `PackageManagerShellCommand.runListPackages` `IllegalArgumentException` while resolving an orphan installer reference (`Unknown package: <redacted>`). This is a PackageManager installer-attribution failure for `-i`, not a missing ADB transport, package-ID validation error, or general unsupported package-list operation. A pinned read-only property query succeeded on the same transport immediately afterward.

The fixed fallback, `pm list packages -U --show-versioncode --user 0`, exited 0 and returned 267 rows in 16,641 bytes. It retained both mixed-case owner-reported identifiers (`com.huawei.localBackup` and `com.huawei.android.FloatTasks`) exactly. The unadorned `pm list packages --user 0` also exited 0 (8,882 bytes); no list limit was raised. The original production command's ten partial rows were not returned as a complete inventory.

`dumpsys package` exited 0 in 278 ms and returned 3,754,428 bytes, below the existing 16 MiB per-stream limit. The active package section contained 268 unique exact-case package headers: 266 of 267 fallback list rows matched exactly, one list row had no detail record, and two dump records were not in that list. The launcher query exited 0 in 74 ms and returned 3,937 bytes / 74 component rows; the production parser identified 72 distinct visible packages. These optional operations were successful; the missing detail remains unknown and does not discard the base package list.

The previous inventory error path invalidated the current selection for any non-cancellation ADB error. This conflated a command failure with a transport/session change. The service now checks the selected serial and transport independently after ordinary operation failures and clears selection only when a fresh check confirms absent, unauthorized, offline/not-ready, unsupported, missing-identity, or changed-session state. It does not choose a replacement device. A failed host refresh preserves the last catalog; a successful refresh still expires an observed changed session.

### Implemented compatibility and regression coverage

When the optional `-i` operation fails with a recognized PackageManager exception or unsupported-command response, the adapter verifies the exact current transport, retries once without installer attribution, and caches that negative capability only for the current device/session revision. It preserves package IDs, UIDs and version codes; marks installer attribution unavailable; marks inventory partial; and exposes a sanitized operation, stage, exit code, stream/byte bounds and allowlisted technical category in Advanced Mode. It does not retry malformed responses, output limits, timeouts, cancellation, arbitrary nonzero exits or a changed session. No output, time, parser-row or APK safety limit was increased.

Optional package-dump and launcher failures now retain independently parsed inventory sections and carry section-specific diagnostics. Package identifiers remain case-sensitive. User-facing guidance describes the failed operation and retry action without recommending reconnection for an unrelated PackageManager error. Regression tests include the sanitized Android 10 exception shape, successful fallback, session-scoped capability caching, mixed-case identifiers, authorization loss before retry, changed transport, ordinary errors that retain selection, and optional-section diagnostics.

### Verification commands and results

The documented low-memory settings were used (one Cargo build job and debug symbols disabled for test/dev); Cargo dependency resolution was offline and locked. No GitHub Actions run, dependency reinstall, clean build or unrelated release build was performed.

| Check | Result |
| --- | --- |
| `cargo check --workspace --all-targets --locked --offline --jobs 1` | Passed after implementation. |
| `cargo test --workspace --locked --offline --jobs 1 -- --test-threads=1` | Passed: 132 tests across workspace crates (77 ADB, 20 APK, 31 core, 4 Tauri), zero failures; doc tests passed. Includes targeted Huawei response and session regressions. |
| `cargo test -p sairtrace-adb --locked --offline --jobs 1 --lib -- --test-threads=1` | Re-run after the optional-output helper and command-classifier refinements: 79 ADB tests passed, zero failures. |
| `cargo fmt --all -- --check` | Passed after the final optional-section helper and command-classifier refinements. |
| `cargo clippy --workspace --all-targets --locked --offline --jobs 1 -- -D warnings` | Passed with warnings denied after the final optional-section helper and command-classifier refinements. |
| `pnpm.cmd check` | Passed: lint, TypeScript, frontend tests (53), and Vite production build. Frontend sources were unchanged after this check. |
| Incremental native Tauri debug build | An initial attempt rebuilt the frontend and Rust sources but could not replace the open executable (`Access is denied`, Windows error 5). After the owner closed SairTrace, `pnpm.cmd tauri build --debug --no-bundle` passed incrementally with one Cargo job and dev/test debug symbols disabled. The final `target/debug/sairtrace-tauri.exe` SHA-256 is `D56A2B4E36218DF169639EEF234249A32F80D8891C02E160ECA261E4C8545A53`. |
| Native startup | The final executable was launched visibly and remained running with the `SairTrace` window. Host ADB showed no device rows after the owner closed the previous app, so the latest-binary Huawei inventory retest is pending reconnection. |

### Native desktop verification status

The owner manually ran Overview authorization/selection, Refresh profiles and Load inventory in the native application and reported that the inventory loaded and the device remained selected. This confirmed the recovery path in the executable open before the final optional-diagnostic/classifier refinements; the owner did not report whether mixed-case rows or the Advanced Mode installer diagnostic were visible. After closing that app, the final executable was built and launched. Host ADB then showed no device rows, so the same flow still needs a read-only check against the freshly rebuilt binary after reconnection. Automated service/parser tests and the direct core-service smoke are not represented as latest-binary UI verification.

The broader evidence-collection architecture review and benign fixture preparation/validation requested for Phase 6 remain pending owner review. Phase 6D compatibility stabilization remains unapproved and unmerged; Phase 7 is unauthorized.
