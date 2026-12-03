# ADR 0006 — Phase 0 build identity

Status: Proposed implementation defaults; owner review pending.

Context: Tauri requires a reverse-domain application identifier and a Windows icon resource to build the desktop host. Product visual identity and the final application identifier remain open.

Decision: Use `io.github.sairwhat.sairtrace` for the Phase 0 build identifier and a neutral placeholder icon so the native shell can compile. The placeholder is not a final logo.

Consequences: The identifier and icon require owner review before packaging or release. Replacing either is expected while distribution remains undecided.
