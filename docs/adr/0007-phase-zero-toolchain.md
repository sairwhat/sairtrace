# ADR 0007 — Phase 0 toolchain and dependency baseline

Status: Proposed implementation baseline; owner review pending.

Context: Phase 0 needs a reproducible Windows-native build without selecting dependencies for unimplemented device features. The empty upstream repository advertises Git SHA-256 object format, and the verified development machine has a stable MSVC toolchain.

Decision: Pin Rust 1.100.1 stable for `x86_64-pc-windows-msvc`, Node.js 26.13.1, pnpm 12.23.0, Tauri CLI/runtime 2.13.0 and tauri-build 2.8.0. Pin frontend dependencies exactly in `package.json` and `pnpm-lock.yaml`; commit `Cargo.lock`; use Rust edition 2024 and resolver 3, and declare Rust 1.100 as the workspace minimum to match the tested toolchain. The Phase 0 capability grants no Tauri API permissions. The Windows application identifier and placeholder icon are recorded separately in ADR 0006.

Consequences: Reproduces the tested host build but does not establish Windows support or device compatibility. Phase 0 intentionally adds no application-layer ADB/device access, persistence, additional async runtime, APK parser or UI component library. Versions and later dependencies require review as their phases begin. License metadata was checked for the locked dependency graphs, but this is not legal approval; no project license is chosen. The Windows release-profile build exceeded available memory in the verified environment, so Phase 0 CI exercises the successful debug-profile no-bundle build. Revisit build profile and target matrix when packaging is authorized.
