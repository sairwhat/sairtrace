# Threat model

## Assets and boundaries

Assets: host files and credentials, Android app data, correct target identity, device availability, local history, APK cache, signing/update keys and user trust. Boundaries: frontend→Rust IPC; Rust→host executable; ADB→device shell; device/APK output→parsers; persistence→domain; optional network→reputation/update. Authorized local operator is assumed; a compromised device, malicious APK or compromised frontend must not gain unrestricted host execution. A fully compromised host/ADB binary is outside guarantees; warn and avoid unsupported assurance claims.

| Threat | Control | Verification |
| --- | --- | --- |
| Host/remote-shell command injection | Fixed operations, strict grammars, trusted executable path, argument arrays, remote-shell-safe construction | Adversarial parser/runner tests |
| Wrong device/user or stale target | Explicit serial/user/session, revalidate generation and identity, short-lived action plan | Multi-device and reconnect tests |
| APK zip traversal/bomb/resource exploit | No code execution, private temp root, size/count/depth/time bounds, no symlink extraction, restricted tools | Malformed APK fixtures |
| Malicious label/icon or frontend compromise | Text rendering, bounded rasterization, local CSP, least privilege IPC, no raw shell, backend safety checks | IPC negative tests and UI review |
| Legitimate app falsely classified | Evidence/coverage, no auto-delete, context, benign fixture controls | Detection tests |
| Critical app deletion / device policy bypass | Deny system/role/admin/unknown protection; no bypass; consent and fresh preflight | Protected target tests |
| Crash or ambiguous mutation | Durable intent, verification, uncertain outcome, no replay | Fault injection |
| Private logs/identifiers leaked | Minimal structured history, local default, explicit redaction/export, no telemetry | Storage/export review |
| Tampered dependency/tool/update | Trusted provenance, lockfiles, checksum/signature review, signed updater if enabled | Dependency and release audit |
| Resource exhaustion | Bounded processes, queues, time and storage; cancellation | Stress tests |

## Residual risks

ADB access is privileged and may outlive SairTrace; advise users to revoke debugging authorizations when finished. OEM differences and restricted visibility can hide evidence. TOCTOU between device queries and mutations cannot be eliminated by ADB; revalidate immediately, serialize local mutations and verify state. Disabling can break user workflows; uninstall may erase data. No APK signature alone proves safety. Optional network requests reveal some connection metadata. Review risks at each phase and before release; do not claim full antivirus capability.
