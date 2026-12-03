# Threat model

## Assets and boundaries

Assets: host files and credentials, Android app data, correct target identity, device availability, local history, APK cache, signing/update keys and user trust. Boundaries: frontend→Rust IPC; Rust→host executable; ADB→device shell; device/APK output→parsers; persistence→domain; optional network→reputation/update. Authorized local operator is assumed; a compromised device, malicious APK or compromised frontend must not gain unrestricted host execution. A fully compromised host/ADB binary is outside guarantees; warn and avoid unsupported assurance claims.

| Threat | Control | Verification |
| --- | --- | --- |
| Host/remote-shell command injection | Fixed operations, strict serial/transport-ID grammars, configured SDK path, argument arrays, fixed property names; no shell fragments from IPC | Parser, process argument, and IPC tests |
| Wrong device/user or stale target | Explicit serial + ADB transport ID, clear selection on catalog/session change or view close, revalidate before/after read, no implicit fallback | Multi-device, transport-ID change, disconnect, and process-target tests |
| ADB server/environment redirects to another host or target | Remove `ANDROID_SERIAL` and ADB server socket/address overrides from child environment; bind selected serial and transport ID | Command environment and argument tests |
| APK zip traversal/bomb/resource exploit | No code execution, private temp root, size/count/depth/time bounds, no symlink extraction, restricted tools | Malformed APK fixtures |
| Malicious label/icon or frontend compromise | Text rendering, bounded rasterization, local CSP, least privilege IPC, no raw shell, backend safety checks | IPC negative tests and UI review |
| Legitimate app falsely classified | Evidence/coverage, no auto-delete, context, benign fixture controls | Detection tests |
| Critical app deletion / device policy bypass | Deny system/role/admin/unknown protection; no bypass; consent and fresh preflight | Protected target tests |
| Crash or ambiguous mutation | Durable intent, verification, uncertain outcome, no replay | Fault injection |
| Private logs/identifiers leaked | Minimal structured history, local default, explicit redaction/export, no telemetry | Storage/export review |
| Tampered dependency/tool/update | Trusted provenance, lockfiles, checksum/signature review, signed updater if enabled | Dependency and release audit |
| Resource exhaustion | Bounded processes, queues, time and storage; cancellation | Stress tests |

## Residual risks

ADB access is privileged and may outlive SairTrace; advise users to revoke debugging authorizations when finished. Phase 2 validates SDK-root structure and an ADB version banner, but does not cryptographically authenticate the executable or its companion DLLs; use only an Android Developers/Android Studio installation. ADB transport identity can still change between list and request; `-s` plus `-t`, pre/post checks, and fail-closed selection reduce but cannot eliminate host/device races. OEM differences and restricted visibility can hide evidence. No APK signature alone proves safety. Optional network requests reveal some connection metadata. Review risks at each phase and before release; do not claim full antivirus capability.
