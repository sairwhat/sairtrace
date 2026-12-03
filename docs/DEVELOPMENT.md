# Development guide

## Environment

Primary IDE: JetBrains RustRover. Proposed first target: Windows. Required tooling for Phase 0: Git, Rustup stable Rust/Cargo, Node.js supported LTS, pnpm, Microsoft C++ Build Tools and Windows SDK (MSVC target), WebView2 per Tauri prerequisites. ADB and SDK Build Tools are not needed for foundation; acquire later via official SDK Manager or approved installation, not random mirrors. Java/JDK may be needed by chosen APK tooling later. Linux/macOS build prerequisites are platform-specific and not yet validated.

Inspect before installing: `git status --short --branch`, `git remote -v`, `rustup show`, `rustc --version`, `cargo --version`, `node --version`, `pnpm --version`. Later: `adb version`, tool paths and versions. Do not silently change global PATH, install system packages or accept licenses for the owner. Pin versions/lockfiles after compatibility checks; do not assume latest versions are compatible. Open repository root in RustRover and configure toolchain and frontend Node interpreter.

### Phase 0 environment record (2026-12-03)

Verified on Windows x64: Rustup 1.29.3; Rust/Cargo 1.100.1 on stable `x86_64-pc-windows-msvc`; rustfmt and Clippy installed; MSVC 19.52.37029 with Windows SDK 10.0.26100.0; Node.js 26.13.1; pnpm 12.23.0; WebView2 Runtime 159.0.4402.36. Native Rust compilation, linking and executable startup were verified. ADB and GitHub CLI were absent; neither is needed by Phase 0. GitHub TCP 443 connectivity was verified.

The GitHub repository had no refs: `git ls-remote --heads --tags https://github.com/sairwhat/sairtrace.git` exited 0 with no output, and the GitHub API reported an empty repository. GitHub advertised SHA-256 object format. The first local SHA-1 bootstrap could not push; its metadata was preserved outside the worktree, then the worktree was initialized with SHA-256 and the documentation baseline was pushed to `main`. Work continues on `feature/phase-0-foundation`; no `develop` branch was created because the documented flow makes it conditional on owner approval.

Exact dependency versions are pinned in `package.json`, `pnpm-lock.yaml`, `Cargo.lock` and `rust-toolchain.toml`. License metadata was reviewed for 152 frontend packages (none missing) and 405 registry Cargo packages (all have license expressions); the two local crates have `publish = false`. This is metadata review, not legal clearance or a project license selection. See [DISTRIBUTION](DISTRIBUTION.md).

## Planned commands

Phase 0 checks use `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked --jobs 1 -- -D warnings`, `cargo test --workspace --locked --jobs 1`, `pnpm install --frozen-lockfile` and `pnpm check` (lint, typecheck, frontend test and Vite build). `cargo check --workspace --locked --jobs 1` and `pnpm tauri build --debug --no-bundle` verify the native host. A release-profile no-bundle Tauri build was attempted and failed during Windows dependency optimization due to host memory exhaustion; CI therefore uses the verified debug build for this phase. Exact results are in [TESTING](TESTING.md). `pnpm tauri dev` and production packaging were not run.

## Git and CI

Remote: https://github.com/sairwhat/sairtrace.git. The empty repository was bootstrapped with a documentation baseline on `main`; Phase 0 work is on `feature/phase-0-foundation`. Proposed flow: `main` for releases, `develop` for integration if owner approves, and feature branches. No merge or release is authorized. Never change remote visibility or branch protections without consent. CI checks formatting/lint/typecheck/tests/build. Later native OS matrix and signed releases belong in protected workflows. Use least-privilege workflow tokens, pinned trusted actions, no secrets in PR builds and no real-device mutations in public CI.

## Phase 0 constraints

Audit existing files and environment, preserve unrelated changes, reconcile these docs, establish tooling and a minimal honest shell. No device access, app inventory, scan, deletion, SDK binary bundling, updater or production signing. Do not select a software license on behalf of owner. Record commands and results, branch/commit/push status and stop for review.
