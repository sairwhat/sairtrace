# SairTrace

Reveal. Trace. Remove. *(Proposed tagline)*

SairTrace is a desktop Android application inspector designed to help users identify, investigate and safely remove unwanted, hidden or suspicious applications from devices they own or are authorized to manage. It uses Android Debug Bridge (ADB) without requiring root. It is not a certified antivirus and cannot guarantee malware detection or removal.

**Status:** Phase 0 is owner-approved and merged. Phase 1 (desktop shell and design system) has owner approval and manual UI acceptance; its merge to `main` is being recorded. Phase 2 (ADB integration and device management) is authorized and beginning; no ADB or device is currently available in the development environment. Application inventory, detection, permission changes and removal remain out of scope. Windows is the proposed first release target; Linux and macOS remain future targets. The repository is [sairwhat/sairtrace](https://github.com/sairwhat/sairtrace.git).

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

See [DEVELOPMENT](docs/DEVELOPMENT.md) for the verified Phase 0 setup and commands. Only the foundation is implemented; device discovery, inspection, scanning, remediation, installers, compatibility and security features are not implemented or verified.

## License

Project license is undecided. No open-source or redistribution permission is granted by this documentation; third-party components retain their own licenses. See [DISTRIBUTION](docs/DISTRIBUTION.md).
