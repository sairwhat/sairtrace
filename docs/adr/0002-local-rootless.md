# ADR 0002 — Local and rootless operation

Status: Accepted direction.

Context: Users need to inspect and remove unwanted Android apps without rooting or sending personal data to a service. Alternatives: companion app, root-only tooling, hosted analysis.

Decision: ADB with explicit authorization and device/user selection; local processing and storage; no mandatory backend, account or companion app. USB first proposed; wireless later with approved pairing. No privilege or policy bypass.

Consequences: Diagnostic visibility and removal are constrained by OS/OEM/policy. Some evidence is unavailable and some actions cannot safely be performed. Optional network services need separate approval and consent.
