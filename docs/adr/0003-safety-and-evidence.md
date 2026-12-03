# ADR 0003 — Explainable findings and controlled remediation

Status: Accepted direction; detailed eligibility and thresholds proposed.

Context: Hidden apps and ordinary apps may share indicators. Automatic removal based on a heuristic risks data loss. Alternatives: opaque ML classifier, automatic quarantine, unrestricted ADB GUI.

Decision: Versioned deterministic evidence rules, explicit uncertainty, no automatic mutation. Backend protection policy applies in both modes. Fresh preview and consent, journal-before-execute and post-action verification. Protected or unknown targets denied.

Consequences: More false-negative/inconclusive results and some legitimate cleanup requests blocked. Safer than permissive heuristics. Validate detailed policy before Phase 8; do not relax it to make tests pass.
