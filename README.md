# SairTrace

Reveal. Trace. Remove. *(Proposed tagline)*

SairTrace is a desktop Android application inspector designed to help users identify, investigate and safely remove unwanted, hidden or suspicious applications from devices they own or are authorized to manage. It uses Android Debug Bridge (ADB) without requiring root. It is not a certified antivirus and cannot guarantee malware detection or removal.

**Status:** Phases 0-5 are owner-approved and merged. Phase 6 and its 6A-6D subphases are authorized on `feature/phase-6-threat-detection`; Phase 6D implementation and local verification are complete and pending owner acceptance. The owner accepted the Phase 6C visual direction as the design baseline, not the complete Phase 6 implementation. Phase 6 remains unapproved and unmerged; Phase 7 is unauthorized. Detection rules are deterministic review indicators, not validated malware detection. The implementation remains local and read-only, with bounded file-backed APK transfer and partial metadata results. An optional Android companion remains a proposed direction; no companion was implemented or installed. ADB and AAPT2 remain user-managed SDK tools. Permission changes and automatic remediation remain out of scope. See [ROADMAP](docs/ROADMAP.md), [TESTING](docs/TESTING.md), and the [evidence-collection study](docs/PHASE-6C-EVIDENCE-ARCHITECTURE.md).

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

See [DEVELOPMENT](docs/DEVELOPMENT.md) for setup and local verification, including the synthetic-only browser preview. Phase 2 discovers an existing Android SDK Platform-Tools installation, lists connection states, supports explicit authorized device selection, and reads basic metadata only on request. Phase 3 adds a read-only, per-user application inventory with session-bound results; Phase 4 adds on-demand local APK label, icon, manifest and descriptive certificate extraction. Phase 5 adds on-demand, read-only permission and special-access evidence for the selected application and Android profile. AAPT2 requires an owner-managed SDK Build-Tools installation; neither ADB nor AAPT2 is bundled or downloaded. Detection remains limited and unvalidated; mutation and removal are outside the authorized phases.

## License

Project license is undecided. No open-source or redistribution permission is granted by this documentation; third-party components retain their own licenses. See [DISTRIBUTION](docs/DISTRIBUTION.md).
