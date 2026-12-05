# SairTrace — agent instructions

Apply these rules to all work in this repository. Read README.md, docs/PRODUCT.md, docs/REQUIREMENTS.md, docs/ARCHITECTURE.md, docs/ROADMAP.md and the relevant module specifications/ADRs before changing code. Existing repository changes and explicit owner instructions take precedence over proposed defaults; report conflicts rather than silently resolving them.

## Execution protocol

1. Inspect repository status, current branch, remotes, existing files, documented approvals and environment. Preserve unrelated changes. Do not overwrite existing work or assume this is an empty repository.
2. Identify the explicitly authorized phase and its acceptance criteria. Report plan, dependencies, risks and any relevant discrepancies. If authorization is absent, stop at planning. Approval of a technology or documentation draft is not approval of a development phase.
3. Implement only the authorized phase. Prefer small, testable changes; keep the Rust core independent of Tauri. Do not add dependencies without a concrete need and license review. Record material choices in ADRs; proposed decisions remain proposed until approved.
4. Run relevant checks; report exact commands, results, unrun tests and environment limitations. Never present fixtures as real scans or claim device compatibility without evidence. Do not hide failures or weaken tests to pass.
5. Update documentation, roadmap, compatibility and changelog/evidence as applicable. Keep approval status distinct from implementation status.
6. Manage branches, commits and pushes within authorized scope; use a feature branch, no force pushes, destructive resets, secret commits or direct protected-branch changes. Do not merge or release without explicit approval. If authentication or permissions prevent a push, report it rather than requesting credentials in chat.
7. Stop after reporting the phase. Wait for the owner's approval before merging or starting the next phase; approval must be recorded with scope and date.

## Development verification policy

- GitHub Actions is manual-only: workflows must not run on `push` or `pull_request`; retain `workflow_dispatch` for owner-requested runs.
- Do not trigger or wait for remote CI during routine development. Use local incremental builds, formatting, linting and relevant tests as the primary verification.
- Reuse installed dependencies and incremental build artifacts. Do not reinstall dependencies or repeat checks when the relevant code and lockfiles have not changed.
- Run the checks relevant to each change. Never omit needed functional or security verification to save time.
- Run a full Tauri debug build when native integration changes or phase acceptance requires it. Defer routine release-profile builds and installer packaging until the distribution phase.
- On memory-constrained Windows hosts, prefer the process-scoped low-memory Cargo settings documented in `docs/DEVELOPMENT.md`: one build job and debug symbols disabled for test/dev profiles. Do not change system pagefile settings or clean/reinstall solely for this workaround.

## Security invariants

- Operate only on devices explicitly authorized by their owner/operator. No root, bootloader unlocking, device-policy bypass or privilege escalation.
- Never provide arbitrary shell, ADB arguments, executable paths or filesystem access through frontend IPC. Use typed commands and backend validation. Host argument arrays alone do not eliminate remote-shell injection; validate every device-side argument against a narrow grammar.
- Keep Tauri command permissions explicit and command-scoped. Add commands to the generated manifest and an allow-only permission before invoking them from the frontend; avoid broad global event-listening grants when a typed command-scoped channel is available.
- Surface device failures through structured, bounded diagnostics (error code, operation, stage, safe byte/limit data, retry guidance and partial-result state). Do not return raw device output, serials, or private package data in diagnostics, and do not recommend reconnection for unrelated failures.
- All device operations explicitly target a selected serial and, when relevant, a supported Android user. Never default to another device after disconnect. Device selection and confirmation expire on connection/session change.
- Treat APKs, app labels/icons, device output, logs, reputation responses and local persisted data as untrusted. Bound bytes, time, memory and concurrency. No APK code execution.
- Read-only discovery is separate from mutation. No automatic removal, blanket debloating or risk-based action without explicit consent. Protect system and policy-critical packages; unknown protection state blocks mutations. No bypass or raw-command escape hatch in Advanced Mode.
- Fail closed for unsafe operations; distinguish unavailable, partial, stale and confirmed findings. Verify actual device state after changes, including uncertain outcomes. Never automatically retry a destructive command.
- No network uploads, telemetry, accounts or cloud dependency for core functionality. No secret or raw log collection by default. Never commit SDK binaries, APKs from user devices, device identifiers, signing keys or private diagnostic data.
- Keep presentation preferences allowlisted and local. Scan and device results remain in memory unless a separately authorized persistence phase changes this policy.
- Use only authorized test devices or emulators with disposable fixtures for mutations. Never run destructive tests on a personal phone by default.

## Completion report

Provide phase and commit/branch, implemented changes, tests run and outcomes, real-device evidence (redacted), known limitations, deviations/ADRs, outstanding decisions and whether push succeeded. End with an explicit approval request for that phase. Do not represent implementation as owner-approved until it is.
