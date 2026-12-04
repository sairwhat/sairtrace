# ADR 0011: Local, bounded APK metadata and resource extraction

- Status: Implemented on the authorized Phase 4 branch; proposed pending owner acceptance.
- Date: 2026-12-04

## Context

Phase 4 requires actual localized labels, icons, manifest data and signer certificate fields from the selected inventory item. Android's compiled manifest/resources require a resource-table parser. APKs and all their outputs are untrusted. The existing inventory contract binds results to one selected device session, Android user, package and observed package identity. Frontend IPC must remain typed and read-only.

The official AAPT2 `dump` interface supports `badging`, `xmltree` and `resources`; `dump resources --values` includes the resource values needed for icon-layer resolution. AAPT2 is part of Android SDK Build-Tools and is not currently installed on the development host. The Android SDK license and redistribution path remain unresolved; SairTrace must not accept SDK terms or bundle the tool on the owner's behalf.

## Decision

Add a small `sairtrace-apk` Rust crate that depends on `sairtrace-core` and has no Tauri or ADB dependency. `sairtrace-core` owns typed label, icon, manifest, certificate and application-metadata service contracts. `sairtrace-adb` implements that service and keeps ADB target/session binding.

Only an explicit selected inventory package can be inspected. The adapter freshly checks the selected Android user and cached inventory identity, invokes the fixed read-only `pm path --user <numeric-user> <validated-package>` operation, validates every returned remote path against a narrow grammar, and uses `exec-out cat <validated-path>` on the already selected serial and transport ID. Multi-APK results require the base APK first and all split paths to be siblings. The selected session is revalidated before returning; disconnect or revision changes discard the result. No raw shell, path, ADB argument, or arbitrary command is exposed through IPC.

Use the newest numerically versioned `aapt2` found under `build-tools` within an absolute `ANDROID_SDK_ROOT`, `ANDROID_HOME`, or standard SDK root. Canonicalization and regular-file checks reject executable symlinks. The executable path is never supplied by the frontend. AAPT2 runs fixed `dump badging`, `dump xmltree`, and `dump resources --values` requests with an empty child environment, separate bounded stdout/stderr, per-process timeouts, and cancellation. AAPT2 is neither downloaded nor bundled; missing Build-Tools yields an actionable `ApkToolsNotFound` state while inventory remains usable.

The analyzer validates the ZIP end record and central directory before parsing, rejects ZIP64, caps APK bytes at 64 MiB, ZIP entries at 10,000, the central directory and APK signing block at 4 MiB each, resource-table rows at 20,000, and any icon entry at 1 MiB. It reads exact validated resource entries without extracting member paths. Raster PNG/WebP dimensions are capped at 512×512 pixels and output is normalized to a 128×128 PNG data URL. The output caps are 2 MiB for badging/XML-tree output, 8 MiB for resource values, and 256 KiB for generated PNG bytes before Base64 encoding (the resulting data URL is about 342 KiB plus its prefix at that maximum). A request permits no more than 16 APKs / 128 MiB total and has a 180-second shared deadline. All split reads and resource parsing are sequential.

A unique, short-lived APK copy is required because AAPT2 consumes a file path. It is removed on normal return and error unwinding; Unix directories use mode 0700. No archive member is extracted and no APK is persisted to app storage. A crash or power loss may leave a temporary file in the host temp directory.

`application-label` fields preserve locale and distinguish available, blank, whitespace-only and missing values. Package ID remains the fallback. PNG/WebP images and bounded simple adaptive icons are rendered; adaptive raster layers are aspect-preserving, centered on bounded 512×512 canvases before composition. VectorDrawable support accepts a strict path/paint allowlist and renders only a generated SVG document. Unsupported resources/transforms stay unsupported. Fully transparent icons are reported as such, without malicious classification.

Extract certificate subject, issuer, dates, scheme and SHA-256 fingerprint using `apk-info-zip`. This is descriptive extraction, not cryptographic signature verification or a trust judgment. A later verification requirement must use a separately reviewed verification tool and contract.

Cache results in memory only, with at most 64 entries / 8 MiB / 10 minutes. Keys bind device session, profile, package, version code and last-update timestamp. Inventory refresh, session change and package-identity changes invalidate cached values. The requested locale is selected again on cache hits. UI fetch is explicitly user initiated, session/package-bound, cancellable, and renders text as text and icons only as generated PNG data.

## Alternatives considered

- Parse binary Android manifests/resources entirely in Rust: deferred because a correct qualifier/resource resolver is a substantial parser surface; AAPT2 is the official installed tool for these formats.
- Download or bundle AAPT2: rejected while SDK terms, redistribution and project distribution review are unresolved.
- Extract APK archive members to disk: rejected because path traversal and crash residue increase risk; only exact bounded icon entries are read into memory.
- Parse arbitrary APK XML/SVG directly in the WebView: rejected; the UI receives sanitized plain label text and generated PNG bytes only.
- Claim signer trust from certificate fields: rejected; no signature verification occurs in this phase.
- Fetch every package's APK during inventory load: rejected because it would transfer and parse hundreds of archives. Metadata is requested for one selected item and bounded sequentially.

## Consequences and limitations

- Phase 4 introduces five pinned direct crates: `apk-info-zip` (Apache-2.0), `base64` (MIT OR Apache-2.0), `image` (MIT OR Apache-2.0; PNG/WebP only), `resvg` (Apache-2.0 OR MIT; defaults disabled), and `zip` (MIT; deflate only). Direct package license metadata was checked. Transitive notice/provenance review remains a distribution gate; this is not legal clearance or project license selection.
- The installed AAPT2 process and Rust decoders run as the desktop user and are not OS-sandboxed. Bounds reduce resource abuse but do not isolate a parser vulnerability. Use official SDK Build-Tools and review OS process isolation before distribution.
- Some adaptive resources, complex VectorDrawable groups/transforms, OEM-specific AAPT output, encrypted/unreadable package paths, and locale variants may be unavailable. Unknown/unsupported metadata is not fabricated.
- The development host currently lacks AAPT2/SDK Build-Tools, and the latest ADB preflight found no connected transport. Automated parser/session tests pass, but real Galaxy A71 APK/resource/signer verification and manual app acceptance remain pending.
- APK fixture for the positive signer-extraction test is a 4,134-byte AOSP `platform/tools/apksig` Apache-2.0 test artifact, attributed under `crates/sairtrace-apk/tests/fixtures/README.md`; no APK from an owner's device is stored.

## Approval reference

The owner authorized Phase 4 on 2026-12-04 for local APK metadata/resource extraction, bounded caching, inventory UI integration and Galaxy A71 verification. Threat scoring, permission changes and app removal remain excluded. Phase 4 is not yet owner-accepted or approved for merge; see [ROADMAP](../ROADMAP.md) and [TESTING](../TESTING.md).
