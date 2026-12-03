# Development guide

## Environment

Primary IDE: JetBrains RustRover. Proposed first target: Windows. Required tooling for Phase 0: Git, Rustup stable Rust/Cargo, Node.js supported LTS, pnpm, Microsoft C++ Build Tools and Windows SDK (MSVC target), WebView2 per Tauri prerequisites. ADB and SDK Build Tools are not needed for foundation; acquire later via official SDK Manager or approved installation, not random mirrors. Java/JDK may be needed by chosen APK tooling later. Linux/macOS build prerequisites are platform-specific and not yet validated.

Inspect before installing: `git status --short --branch`, `git remote -v`, `rustup show`, `rustc --version`, `cargo --version`, `node --version`, `pnpm --version`. Later: `adb version`, tool paths and versions. Do not silently change global PATH, install system packages or accept licenses for the owner. Pin versions/lockfiles after compatibility checks; do not assume latest versions are compatible. Open repository root in RustRover and configure toolchain and frontend Node interpreter.

## Planned commands

After Phase 0 creates scripts, expected checks are `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `pnpm install --frozen-lockfile` (after lockfile exists), `pnpm lint`, `pnpm typecheck`, `pnpm test`, `pnpm build`, `pnpm tauri dev` and `pnpm tauri build`. These are intended script contracts, not verified working commands. Document actual commands and platform limitations after scaffolding.

## Git and CI

Remote: https://github.com/sairwhat/sairtrace.git. Inspect actual branches before proposing changes. Proposed flow: `main` for releases, `develop` for integration if owner approves, `feature/phase-0-foundation` etc. Codex creates feature branches, commits and pushes authorized work; no merge or release until approval. Never change remote visibility or branch protections without consent. If repository is empty, bootstrap branch strategy explicitly during Phase 0. CI checks formatting/lint/typecheck/tests/build; later native OS matrix and signed releases in protected workflows. Use least-privilege workflow tokens, pinned trusted actions, no secrets in PR builds and no real-device mutations in public CI.

## Phase 0 constraints

Audit existing files and environment, preserve unrelated changes, reconcile these docs, establish tooling and a minimal honest shell. No device access, app inventory, scan, deletion, SDK binary bundling, updater or production signing. Do not select a software license on behalf of owner. Record commands and results, branch/commit/push status and stop for review.
