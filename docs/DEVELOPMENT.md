# Development guide

## Environment

Primary IDE: JetBrains RustRover. Proposed first target: Windows. Required tooling for Phase 0: Git, Rustup stable Rust/Cargo, Node.js supported LTS, pnpm, Microsoft C++ Build Tools and Windows SDK (MSVC target), WebView2 per Tauri prerequisites. ADB and SDK Build Tools are not needed for foundation; acquire later via official SDK Manager or approved installation, not random mirrors. Java/JDK may be needed by chosen APK tooling later. Linux/macOS build prerequisites are platform-specific and not yet validated.

Inspect before installing: `git status --short --branch`, `git remote -v`, `rustup show`, `rustc --version`, `cargo --version`, `node --version`, `pnpm --version`. Later: `adb version`, tool paths and versions. Do not silently change global PATH, install system packages or accept licenses for the owner. Pin versions/lockfiles after compatibility checks; do not assume latest versions are compatible. Open repository root in RustRover and configure toolchain and frontend Node interpreter.

### Phase 0 environment record (2026-12-03)

Verified on Windows x64: Rustup 1.29.3; Rust/Cargo 1.100.1 on stable `x86_64-pc-windows-msvc`; rustfmt and Clippy installed; MSVC 19.52.37029 with Windows SDK 10.0.26100.0; Node.js 26.13.1; pnpm 12.23.0; WebView2 Runtime 159.0.4402.36. Native Rust compilation, linking and executable startup were verified. ADB and GitHub CLI were absent; neither is needed by Phase 0. GitHub TCP 443 connectivity was verified.

The GitHub repository had no refs: `git ls-remote --heads --tags https://github.com/sairwhat/sairtrace.git` exited 0 with no output, and the GitHub API reported an empty repository. GitHub advertised SHA-256 object format. The first local SHA-1 bootstrap could not push; its metadata was preserved outside the worktree, then the worktree was initialized with SHA-256 and the documentation baseline was pushed to `main`. Work continues on `feature/phase-0-foundation`; no `develop` branch was created because the documented flow makes it conditional on owner approval.

Exact dependency versions are pinned in `package.json`, `pnpm-lock.yaml`, `Cargo.lock` and `rust-toolchain.toml`. License metadata was reviewed for 152 frontend packages (none missing) and 405 registry Cargo packages (all have license expressions); the two local crates have `publish = false`. This is metadata review, not legal clearance or a project license selection. See [DISTRIBUTION](DISTRIBUTION.md).

### Phase 2 ADB setup

The ADB adapter requires an owner-managed Android SDK Platform-Tools installation. It discovers only `ANDROID_SDK_ROOT`, `ANDROID_HOME`, and the platform's standard Android SDK path; the frontend cannot supply an executable path. Use Android Studio SDK Manager or the official Android Developers Platform-Tools page. SairTrace does not download, bundle, or install SDK binaries and does not accept SDK licenses for the owner. USB debugging authorization must be approved on the unlocked device; revoke the host authorization from Developer options when finished. Refresh and selection require an ADB `transport_id`; older output without a stable session ID is listed but cannot be selected.

### Phase 4 APK metadata setup

APK metadata inspection also needs the owner-managed Android SDK Build-Tools package containing `aapt2.exe` on Windows (or `aapt2` on other hosts). Discovery is restricted to versioned `build-tools/<version>/` directories under `ANDROID_SDK_ROOT`, `ANDROID_HOME`, or the standard SDK location; the newest numeric version is tried first. In Android Studio, use **Tools → SDK Manager → SDK Tools → Android SDK Build-Tools** and install a version whose directory contains AAPT2. The current implementation neither downloads nor bundles AAPT2 and never accepts SDK terms on the owner's behalf. Without it, the inventory remains usable and the detail view explains the missing prerequisite; APK metadata stays unavailable.

The Phase 4 Rust dependencies are pinned in `Cargo.lock`: `apk-info-zip` (Apache-2.0) extracts descriptive signer fields; `image` (MIT OR Apache-2.0, PNG/WebP features only) decodes bounded raster icons; `resvg` (Apache-2.0 OR MIT, default features disabled) renders sanitized vector paths; `zip` (MIT, deflate only) reads exact bounded archive entries; and `base64` (MIT OR Apache-2.0) creates the PNG data URL. This is a direct-dependency metadata review, not project license selection or release legal clearance. Transitive notices and release distribution still require review.

### Phase 5 permission analysis

Permission and special-access inspection reuses the selected, authorized ADB connection and requires no extra SDK package or project dependency. Reads are initiated for one selected inventory package and profile. The adapter runs only fixed read-only package-manager, AppOps, secure-settings, device-policy and device-idle operations. It never grants/revokes permissions, changes AppOps, disables services or administrators, or removes packages. Android and OEM output varies; treat unknown/unavailable results as unknown rather than denial. See [ADR 0012](adr/0012-phase-five-permission-analysis.md) for the command and evidence contract.

Permission probe failures are isolated by section: parsed rows from a partially malformed AppOps response remain visible, conflicting modes become unknown, and other successful probes remain usable. Advanced Mode reports the fixed operation, outcome, completed response size versus cap, and malformed/conflicting row counts without displaying raw device output. The package-dump cap is 4 MiB following an observed 2.41 MiB response on one Android 13 device; larger responses remain bounded and may be unavailable. See [ADR 0013](adr/0013-phase-five-adb-output-reliability.md) for the stabilization record and audited inventory/APK limits.

## Local verification workflow

Use local incremental verification as the routine path. Keep the existing dependency installation and Cargo target cache. Run `pnpm install --frozen-lockfile` only for a fresh environment or after dependency/lockfile changes. Run `pnpm check` for frontend changes; it covers lint, typecheck, tests and Vite build. When Rust files change, run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked --jobs 1 -- -D warnings`, and `cargo test --workspace --locked --jobs 1`. Use `cargo check --workspace --locked --jobs 1` or a full `pnpm tauri build --debug --no-bundle` when Rust/native integration changes or phase acceptance requires a desktop build. Avoid repeating unaffected checks.

### Frontend visual preview

Use `pnpm ui:preview` to run the isolated browser preview at `http://127.0.0.1:1421`. It uses a separate Vite config and entry under `preview/`, binds only to loopback, and contains clearly labeled `org.example.*` fixtures. It has no Tauri IPC or device-service imports. The state picker covers disconnected/connected overview, inventory details, active/completed/partial scans, findings, insufficient evidence, and errors; theme and information mode can also be changed.

`pnpm ui:preview:build` builds that preview into `preview-dist/`. The directory is ignored by Git and ESLint. The regular `pnpm build` and Tauri build use the production entry and `dist/`; preview fixture markers must not appear in that output. Browser preview is for layout and interaction review, not evidence of native IPC/device behavior or owner acceptance.

### Recommended low-memory Cargo configuration

On memory-constrained Windows hosts, use one Cargo job and disable debug symbols for the test and development profiles in the current shell before running relevant checks. This configuration passed the Phase 2 workspace tests and native Tauri debug build after earlier pagefile-related failures:

```powershell
$env:CARGO_BUILD_JOBS = '1'
$env:CARGO_PROFILE_TEST_DEBUG = '0'
$env:CARGO_PROFILE_DEV_DEBUG = '0'
cargo test --workspace --locked --jobs 1 -- --test-threads=1
pnpm.cmd tauri build --debug --no-bundle
```

These overrides are process-scoped; they do not alter `Cargo.toml`, release settings, or Windows pagefile configuration. Keep the existing incremental target cache and installed dependencies. Do not clean or reinstall as a memory workaround. The single-job build may take longer, and release-profile memory remains a separate distribution limitation.

Phase 1 adds test-only `@testing-library/react`, `@testing-library/dom`, `@testing-library/user-event` and `jsdom` dependencies, pinned exactly in `package.json` and `pnpm-lock.yaml`; the application runtime dependency set is unchanged. They support DOM-level keyboard and state tests, not device simulation.

Phase 2 adds `@tauri-apps/api` 2.13.0 for the typed IPC bridge (Apache-2.0 OR MIT per package metadata); the Rust adapter uses the standard library and the local core only. No ADB binary or new Rust process/runtime dependency was added.

Do not trigger or wait for GitHub Actions during routine development. The workflow is retained for manual `workflow_dispatch` runs and must not subscribe to pushes or pull requests. Never omit relevant security or functional verification to save time. Defer routine release-profile builds and installer packaging until Phase 13. The Phase 0 release-profile Tauri build exceeded available memory during Windows dependency optimization; this remains an open distribution limitation. Exact Phase 0 evidence is in [TESTING](TESTING.md).

## Git and CI

Remote: https://github.com/sairwhat/sairtrace.git. Phases 0–5 are accepted and merged; Phase 5 merge commit is `f374861`. Phase 6 and its authorized 6A stabilization/redesign are implemented and locally verified on `feature/phase-6-threat-detection`; owner-operated UI/device verification and acceptance remain pending, and the branch must remain unmerged. Proposed flow: `main` for releases, `develop` for integration if owner approves, and feature branches. Never change remote visibility or branch protections without consent. GitHub Actions is manual-only through `workflow_dispatch`; pushes and pull requests do not trigger it. Keep least-privilege workflow permissions, pinned trusted actions, no secrets in workflows and no real-device mutations in CI.

## Phase boundaries

Phase 0 established the tooling and honest shell. Phase 1 added the desktop presentation shell, was manually accepted and owner-approved on 2026-12-03, and merged to `main` as `c2279fe`. Phase 2 is owner-approved and merged as `93d56c5`. Phase 3 was manually accepted, approved and merged on 2026-12-04. Phase 4 was owner-approved and merged as `8ffad62` on 2026-12-04. Phase 5 (Permission and Special Access Analysis) was owner-approved, merged and pushed on 2026-12-05. Phase 6 (Threat Detection Engine) was separately authorized 2026-12-05. Phase 6A stabilization, diagnostics, and redesign was authorized 2026-12-06 and is implemented/local-verified; owner UI/device verification and acceptance remain pending. Neither authorization implies approval to merge or start Phase 7. Device mutation and remediation remain out of scope. Do not select a software license or accept Android SDK terms on behalf of the owner.

Phase 6B coverage, fixture, and workstation redesign work was authorized 2026-12-06 on the existing Phase 6 branch. Its automated checks, read-only Galaxy A71 core-service scans, and incremental native debug build are recorded in [TESTING](TESTING.md). The native app window starts, but the host could not expose rendered WebView content for an actual UI-started scan or Light/Dark visual acceptance; Phase 6 remains unapproved and unmerged pending owner review. The benign Android fixture project is source-only and must only be built/run on an isolated emulator or dedicated test device, never installed on the personal A71 without explicit approval.

### Phase 6 scan verification

The Threat Detection view requires the selected, authorized device and an explicit profile. Smart Scan is the default; Quick reads inventory only, and Deep performs more bounded permission and selective metadata checks. Every strategy has explicit attempt, duration, transfer, and temporary-staging limits, and the UI reports actual coverage and bytes. “No concerning findings” is scoped to a fully inspected package and is not a safety verdict. A scan holds the selected device session and remains read-only; do not interpret fixtures as real-device results. See [DETECTION](DETECTION.md) and [ADR 0014](adr/0014-phase-six-threat-detection.md).

## Phase 6C review boundary

The isolated browser preview is available through `pnpm ui:preview` at `http://127.0.0.1:1421`; it contains synthetic fixtures and has no device or scan-service imports. Run `pnpm ui:preview:build` to verify its separate output. The normal `pnpm build` and Tauri build use only the production entry. Native visual acceptance remains an owner review gate even when frontend tests, preview builds, and native process startup pass. Phase 6C does not authorize companion implementation, installation, architecture replacement, Phase 6 merge, or Phase 7.

## Phase 6D review boundary

The owner accepted the Phase 6C visual direction as the baseline for readability refinements on 2026-12-06. Phase 6D adds persisted interface scale, improved scan coverage/result hierarchy, and read-only APK-size preflight within the existing transfer budget. Phase 6 remains pending owner acceptance and unmerged; no Phase 7 work is authorized. Use the fixture-local Gradle Wrapper documented in `fixtures/android-detection-lab/README.md` rather than a globally installed Gradle. This host currently lacks Android Platform 36 and the cached Gradle distribution cannot initialize its Windows native services; do not accept SDK terms or install test APKs without a separate owner action.
