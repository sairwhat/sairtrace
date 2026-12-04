# SairTrace

Reveal. Trace. Remove. *(Proposed tagline)*

SairTrace is a desktop Android application inspector designed to help users identify, investigate and safely remove unwanted, hidden or suspicious applications from devices they own or are authorized to manage. It uses Android Debug Bridge (ADB) without requiring root. It is not a certified antivirus and cannot guarantee malware detection or removal.

**Status:** Phases 0–3 are owner-approved and merged. Phase 4 (APK metadata and resource extraction) was owner-approved and authorized for merge on 2026-12-04; its merge is being recorded. The authorized Galaxy A71 UI flow showed localized labels, a missing-icon fallback for a split-installed app, and an adaptive icon for a system app with no launcher activity. The owner noted that the latter icon appears different from the expected device icon; the reference image was not available for comparison. Recorded Phase 4 technical debt covers adaptive icon fidelity, configured APK/resource limits, cryptographic signature verification, and distinguishing absent resources from extraction failures. Phase 5 (Permission and Special Access Analysis) was separately authorized on 2026-12-04; Phase 6 and later remain unauthorized. See [ROADMAP](docs/ROADMAP.md) and [TESTING](docs/TESTING.md). The development host has Platform-Tools 37.0.3-16887417 and owner-installed Build-Tools 36.0.0/AAPT2 2.20-13193326; neither ADB nor AAPT2 is bundled or downloaded by SairTrace. Threat scoring, permission changes, disabling and removal remain out of scope. The existing one-device probe does not establish broader compatibility. Windows is the proposed first release target; Linux and macOS remain future targets. The repository is [sairwhat/sairtrace](https://github.com/sairwhat/sairtrace.git).

## Product direction

- Local-first scanning and remediation; no mandatory account, server or telemetry.
- Simple and Advanced views backed by the same engine and safety policy.
- Explainable findings, including explicit gaps in evidence.
- Explicit consent before any device mutation; protected packages are not removal targets.

## Documentation

| File | Purpose |
| --- | --- |
| [AGENTS.md](AGENTS.md) | Mandatory Codex workflow and boundaries |
| [PRODUCT](docs/PRODUCT.md) | Vision, scope and decision register |
| [REQUIREMENTS](docs/REQUIREMENTS.md) | Functional and nonfunctional requirements |
| [ARCHITECTURE](docs/ARCHITECTURE.md) | Modules, data contracts and security boundaries |
| [ROADMAP](docs/ROADMAP.md) | Phases and approval gates |
| [DEVELOPMENT](docs/DEVELOPMENT.md) | RustRover, tooling and Git workflow |
| [COMPATIBILITY](docs/COMPATIBILITY.md) | Device and platform validation |
| [TESTING](docs/TESTING.md) | Test strategy and release checks |
| [THREAT_MODEL](docs/THREAT_MODEL.md) | Security risks and controls |
| [DETECTION](docs/DETECTION.md) | Evidence, classification and trace rules |
| [REMEDIATION](docs/REMEDIATION.md) | Safe operations and recovery |
| [DISTRIBUTION](docs/DISTRIBUTION.md) | Packaging, licensing and updates |
| [ADR index](docs/adr/README.md) | Architecture decisions |
| [REFERENCES](docs/REFERENCES.md) | Official technical references |

## Getting started

See [DEVELOPMENT](docs/DEVELOPMENT.md) for setup and local verification. Phase 2 discovers an existing Android SDK Platform-Tools installation, lists connection states, supports explicit authorized device selection, and reads basic metadata only on request. Phase 3 adds a read-only, per-user application inventory with session-bound results; Phase 4 adds on-demand local APK label, icon, manifest and descriptive certificate extraction. Phase 4 requires an owner-installed AAPT2 from SDK Build-Tools; neither tool is bundled or downloaded. Threat scoring, remediation, installers, and broad device compatibility remain unimplemented or unverified.

## License

Project license is undecided. No open-source or redistribution permission is granted by this documentation; third-party components retain their own licenses. See [DISTRIBUTION](docs/DISTRIBUTION.md).
