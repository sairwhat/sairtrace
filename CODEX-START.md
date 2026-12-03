# Codex handoff template

Use this template only after copying these documents into the repository and reviewing them. Replace `<AUTHORIZED_PHASE>` with the phase explicitly approved by the owner. Sending a technology preference or documentation draft does not authorize implementation. Record approval scope and date in `docs/ROADMAP.md`.

---

You are the implementation agent for SairTrace. The official repository is https://github.com/sairwhat/sairtrace.git. Read `AGENTS.md`, `README.md` and all project documentation before making changes. Treat documentation as the planning baseline, not proof that implementation exists.

The owner authorizes `<AUTHORIZED_PHASE>` only. Inspect current repository status, branches/remotes, approvals and environment; preserve unrelated work and report conflicts or missing prerequisites. Implement only that phase according to its acceptance criteria. Keep the Rust core independent of Tauri, use dependencies only when justified and license-reviewed, and do not silently change architectural decisions. Follow the security invariants and local-first verification policy in `AGENTS.md`. Update implementation status, compatibility, testing evidence and ADRs as applicable. Commit and push the authorized feature branch. Do not merge or start another phase without explicit approval. Stop with the branch, commit, checks, limitations and outstanding decisions.
