# SairTrace

Reveal. Trace. Remove. *(Proposed tagline)*

SairTrace is a desktop Android application inspector designed to help users identify, investigate and safely remove unwanted, hidden or suspicious applications from devices they own or are authorized to manage. It uses Android Debug Bridge (ADB) without requiring root. It is not a certified antivirus and cannot guarantee malware detection or removal.

**Status:** Phases 0-5 are owner-approved and merged. Phase 5, including stabilization, was approved and merged on 2026-12-05 after manual confirmation that Chrome metadata and the Android system package work; the framework-owned Chrome icon limitation was accepted. Phase 6 (Threat Detection Engine) was authorized on 2026-12-05 and is implemented and locally verified on `feature/phase-6-threat-detection`; owner-operated Galaxy A71 Smart Scan verification and acceptance remain pending. Phase 6 is unmerged and Phase 7 is unauthorized. The detection rules are deterministic review indicators, not validated malware detection. The Phase 5 implementation uses bounded file-backed APK transfer, selective resource lookup, and explicit partial icon results. ADB and AAPT2 remain user-managed SDK tools. Permission changes and automatic remediation remain out of scope. See [ROADMAP](docs/ROADMAP.md) and [TESTING](docs/TESTING.md).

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

See [DEVELOPMENT](docs/DEVELOPMENT.md) for setup and local verification. Phase 2 discovers an existing Android SDK Platform-Tools installation, lists connection states, supports explicit authorized device selection, and reads basic metadata only on request. Phase 3 adds a read-only, per-user application inventory with session-bound results; Phase 4 adds on-demand local APK label, icon, manifest and descriptive certificate extraction. Phase 5 adds on-demand, read-only permission and special-access evidence for the selected application and Android profile. AAPT2 requires an owner-managed SDK Build-Tools installation; neither ADB nor AAPT2 is bundled or downloaded. Threat scoring, remediation, installers, and broad device compatibility remain unimplemented or unverified.

## License

Project license is undecided. No open-source or redistribution permission is granted by this documentation; third-party components retain their own licenses. See [DISTRIBUTION](docs/DISTRIBUTION.md).
