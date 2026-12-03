# ADR 0005 — Local persistence

Status: Proposed.

Context: Need structured history and durable action intent without cloud accounts. Alternatives: JSON files, ephemeral-only state.

Proposal: SQLite behind repository ports, transactional migrations, minimal structured metadata, temporary APK cache, no raw logs/private APK persistence by default. Explicit history deletion and diagnostic export.

Consequences: Requires schema migration and fault handling; durable journal before any mutation; retention and backup policy need review. SQLite library selection and encryption-at-rest decision remain open. Do not claim local files are encrypted by default.
