# Threat model

## Assets and boundaries

Assets: host files and credentials, Android app data, correct target identity, device availability, local history, APK cache, signing/update keys and user trust. Boundaries: frontend→Rust IPC; Rust→host executable; ADB→device shell; device/APK output→parsers; persistence→domain; optional network→reputation/update. Authorized local operator is assumed; a compromised device, malicious APK or compromised frontend must not gain unrestricted host execution. A fully compromised host/ADB binary is outside guarantees; warn and avoid unsupported assurance claims.

| Threat | Control | Verification |
| --- | --- | --- |
| Host/remote-shell command injection | Fixed operations, strict serial/transport-ID grammars, configured SDK path, argument arrays, fixed property names; no shell fragments from IPC | Parser, process argument, and IPC tests |
| Wrong device/user or stale target | Explicit serial + ADB transport ID, clear selection on catalog/session change or view close, revalidate before/after read, no implicit fallback | Multi-device, transport-ID change, disconnect, and process-target tests |
| Inventory result crosses device session/profile | Bind each request to the selected serial and current transport ID; re-enumerate profiles; include opaque device ID, session revision and user ID in results; discard UI results when that key changes | Simulated transport change, cancellation tests, and real-device read-only inventory |
| Malformed or excessive package-manager output | Fixed package-manager commands, strict package ID parsing, per-operation time/output/package/profile bounds, explicit partial/unknown states; never use package data as a command argument | Synthetic malformed/oversized parser tests and bounded child-process tests |
| ADB server/environment redirects to another host or target | Remove `ANDROID_SERIAL` and ADB server socket/address overrides from child environment; bind selected serial and transport ID | Command environment and argument tests |
| APK traversal, archive bomb or oversized resource | Strict package-manager path grammar, ZIP64 rejection, bounded archive index/entry/image/resource counts and sizes, no archive path extraction, bounded child output and operation deadline | Synthetic malformed/oversized archive, traversal, image-dimension and process-limit tests |
| Compromised or misdirected AAPT2 | Discover only a regular canonical executable inside user-managed SDK Build-Tools; no executable path from IPC; run fixed commands with bounded output/time and an empty child environment; never execute APK code | Discovery/path checks, fixed-command and timeout/cancellation tests |
| Malicious label/icon or frontend compromise | Labels render as text; UI accepts only generated PNG data URLs; vector paths are allowlisted and converted to generated SVG before rasterization; local CSP, least privilege IPC and backend validation | Hostile label, vector path and UI tests |
| Legitimate app falsely classified | Evidence/coverage, no auto-delete, context, benign fixture controls | Detection tests |
| Critical app deletion / device policy bypass | Deny system/role/admin/unknown protection; no bypass; consent and fresh preflight | Protected target tests |
| Crash or ambiguous mutation | Durable intent, verification, uncertain outcome, no replay | Fault injection |
| Private logs/identifiers leaked | Minimal structured history, local default, explicit redaction/export, no telemetry | Storage/export review |
| Tampered dependency/tool/update | Trusted provenance, lockfiles, checksum/signature review, signed updater if enabled | Dependency and release audit |
| Resource exhaustion | Bounded processes, queues, time and storage; cancellation | Stress tests |

## Residual risks

ADB access is privileged and may outlive SairTrace; advise users to revoke debugging authorizations when finished. Phase 2 validates SDK-root structure and an ADB version banner, but does not cryptographically authenticate the executable or its companion DLLs; use only an Android Developers/Android Studio installation. ADB transport identity can still change between list and request; `-s` plus `-t`, pre/post checks, and fail-closed selection reduce but cannot eliminate host/device races. Inventory reads one bounded multi-profile `dumpsys package` response but exposes only the selected profile's enabled state; OEM/version output differences and Android package visibility can hide evidence. No package with no launcher result is classified as malicious. No APK signature alone proves safety. Optional network requests reveal some connection metadata. Review risks at each phase and before release; do not claim full antivirus capability.

Phase 4 parses untrusted APKs using Rust archive/image code and launches AAPT2 as the current desktop user; the subprocess has no environment variables but is not OS-sandboxed. Byte, output, count, image and time bounds reduce resource abuse but cannot prevent a parser vulnerability from affecting the user's account. Use only official, user-managed SDK Build-Tools. Review process isolation before distribution. The temporary APK copy is deleted during normal return and error unwinding; power loss or process abort can leave a file in the host temp directory.
