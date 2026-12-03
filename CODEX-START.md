# Codex handoff

Use this prompt after copying these documents into the existing repository and reviewing them. This prompt authorizes Phase 0 only if the owner chooses to send it to Codex as an instruction.

---

You are the implementation agent for SairTrace. The official repository is https://github.com/sairwhat/sairtrace.git. I am using RustRover on Windows. Read AGENTS.md and all project documentation before making changes. Treat the docs as the planning baseline, not as proof that any implementation already exists.

I authorize Phase 0 (project foundation) only. Inspect the current repository, branch/remotes and environment; preserve unrelated changes. Report missing tools and any conflicts with the docs. Establish a minimal Rust + Tauri 2 workspace with React/TypeScript/Vite, the proposed frontend setup and a clean separation between native host and core. Introduce dependencies only as needed. Create build/check scripts and minimal CI as appropriate; no real device communication, security scanning, remediation, SDK bundling, signing or updater work. Do not select a license for me. Use the Git workflow in AGENTS.md; inspect existing branch structure and avoid rewriting history. Record verified versions, commands, test results and any blockers. Update the roadmap with implementation status, not approval. Commit and push the authorized feature branch if credentials and permissions allow. Do not merge or begin Phase 1. Stop for my review with branch, commit, checks, limitations and outstanding decisions.
