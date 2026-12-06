# Distribution and licensing

No backend, cloud database or account required for the core. Proposed Windows-first distribution through GitHub Releases; Linux/macOS packages later after native validation. Tauri packaging candidates: Windows MSI/NSIS, Linux AppImage/deb/rpm where supported, macOS dmg. These are candidate formats, not generated artifacts.

Phase 0 reviewed dependency license metadata from the locked graphs: 152 frontend packages and 405 registry Cargo packages had license expressions; the two local crates are unpublished. No project license was selected and this check is not a legal determination. Third-party notices, license text obligations, transitive dependency provenance and release redistribution terms still require review before distribution.

## Android tools

SDK tool licensing and redistribution remain unresolved. Do not commit or bundle downloaded Google SDK binaries or accept terms on behalf of users until distribution review. Initial development can use user-provided officially installed ADB and Build Tools, with clear discovery/version checks and manual official installation guidance. Evaluate distribution alternatives individually, including provenance, license texts, notices and platform-specific dependencies. ADB source license does not automatically authorize redistribution of Google's packaged SDK binaries. Do not use arbitrary mirrors. Document any external Java runtime needs. A public release must provide a lawful, usable acquisition path.

Phase 2 implements this user-managed path: SairTrace discovers Platform-Tools already installed through Android Studio SDK Manager or downloaded from Android Developers. It does not download, bundle, install, or update ADB. Google documents Platform-Tools acquisition through SDK Manager/`sdkmanager`; SDK Manager installation may require license acceptance. SairTrace does not accept those terms for the owner. This avoids making an unreviewed redistribution choice; it is not a legal conclusion about which SDK components may be redistributed. Before packaging, review applicable Google SDK terms, binary provenance, license texts, notices, and the long-term lawful acquisition path with counsel.

Phase 4 likewise uses a user-managed Android SDK Build-Tools installation for AAPT2 and does not redistribute or install it. New direct Rust dependencies are narrowly feature-configured and their published Cargo.toml license expressions were checked: `apk-info-zip` Apache-2.0; `base64` and `image` MIT OR Apache-2.0; `resvg` Apache-2.0 OR MIT; and `zip` MIT. `image` enables only PNG/WebP and `zip` only deflate. AAPT2 remains an external host prerequisite. This direct metadata review does not clear transitive notices or legal obligations; complete those reviews before distribution.

Phase 6C adds a pinned, locally hosted Inter Variable font through `@fontsource-variable/inter` 5.3.0. Its SIL Open Font License text is preserved at [licenses/Inter-OFL.txt](licenses/Inter-OFL.txt); include required copyright/license notices with any release that ships the font files. This does not select a project license or clear unrelated dependencies.

An Android inspection companion remains a feasibility-study proposal only. No APK, signing key, install/uninstall path, package-visibility permission, or distribution workflow is implemented or authorized. Before distributing a helper, review Google Play's restricted `QUERY_ALL_PACKAGES` declaration process, Android developer-verification registration requirements for direct installs, signing/key custody, update/revocation, and user consent. A Play use-case example is not approval. Keep ADB-only operation available unless the owner approves a separate architecture and release plan.

## Release security

Pin dependencies, review advisories and licenses, produce checksums and third-party notices, use controlled release credentials. Windows code signing and macOS signing/notarization may cost money; exact arrangements open. Tauri updater signing is separate from OS installer signing. Optional updater should use trusted HTTPS endpoints, verified signed artifacts, user-controlled checks/install, rollback/recovery planning and no required connectivity. GitHub Releases can host static update metadata; no dedicated server necessary. Do not enable updates before key ownership and release process reviewed. No unsigned auto-update fallback. Protect private signing keys; never commit them.

## Open release gates

- Product license/business model and repository visibility; no license selected in this bundle.
- Name/trademark clearance and visual identity.
- Host/Android support matrix and lawful SDK distribution path.
- Signing ownership, build provenance, support/reporting channel, privacy notice, retention and updater policy.
- Maintainer-approved release workflow and clean-machine installation test.

A zero recurring server cost is a design aim, not a guarantee of zero distribution costs. Hosting limits and signing costs must be verified when publishing.
