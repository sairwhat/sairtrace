# ADR 0004 — Release distribution

Status: Proposed.

Context: Offline desktop app should not require infrastructure. Alternatives: dedicated update server, app stores, direct website hosting.

Proposal: Windows-first GitHub Releases; later native Linux/macOS builds. Optional signed updates via static release metadata; user-installed official Android tools until legal distribution path decided.

Consequences: Low recurring infrastructure cost, but OS signing, licenses and compatibility work remain. Owner must approve licensing, tool packaging and updater policy before release.
