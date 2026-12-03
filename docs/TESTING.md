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

## Gate report

Record exact commands, exit statuses, test counts, relevant commit, platform/tool versions, manual steps, skipped tests and blockers. A fixture pass is not a hardware pass. Release requires clean-machine setup, security review and validated supported matrix.
