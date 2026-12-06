# Development examples

`phase6_device_scan` is an aggregate-only, read-only verification harness for the explicitly authorized Galaxy A71 / Android 13. It refuses to select anything unless exactly one ready USB device reports model `SM-A715F` and an A71 product hint, then checks release 13 / API 33 before running user 0 scans. Output excludes serials, transport IDs, package IDs, and raw ADB output. It runs Quick, Smart, and Deep sequentially under the same scan budgets and session lease used by the core. It is not part of the shipped frontend or an arbitrary-command interface.

Run from the repository root with the documented low-memory Cargo environment:

```powershell
$env:CARGO_BUILD_JOBS = '1'
$env:CARGO_PROFILE_DEV_DEBUG = '0'
cargo run -p sairtrace-adb --example phase6_device_scan --locked --offline
cargo run -p sairtrace-adb --example phase6_device_scan --locked --offline -- deep
```

Omit the optional final argument to run Quick, Smart, and Deep in sequence; or pass only `quick`, `smart`, or `deep`. The aggregate result includes section error codes, but no package IDs or raw diagnostics. Each metadata operation remains read-only and transfers only the selected APKs chosen by the bounded scheduler. Smart is capped at four metadata attempts / 256 MiB total transfer. Deep is capped at twelve / 768 MiB. Do not run against another device; use a disposable emulator for fixture APKs.
