# Testing strategy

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

## Gate report

Record exact commands, exit statuses, test counts, relevant commit, platform/tool versions, manual steps, skipped tests and blockers. A fixture pass is not a hardware pass. Release requires clean-machine setup, security review and validated supported matrix. No test outcomes are claimed by this bundle.
