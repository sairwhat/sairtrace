# Product definition

## Vision

SairTrace helps ordinary Android users identify the application behind unexpected advertisements and other unwanted behavior, then make informed, safe removal decisions. Technicians and power users are secondary audiences; security researchers may benefit from advanced inspection later.

## Product experience

A guided journey: connect and authorize device → choose device/profile → read-only inventory → inspect findings → optionally start a trace during an incident → review actions and consequences → explicitly confirm → verify outcome → view history. Simple Mode uses plain language and guided choices. Advanced Mode exposes technical evidence and diagnostics without weakening protection. Both use the same Rust engine.

## Scope

Core: app inventory, missing/blank labels and icons, launcher visibility, application identity and source, permission and special-access review, explainable suspicious indicators, best-effort activity tracing, safe stop/disable/re-enable/uninstall where supported, local operation history. Advanced: APK metadata and signatures, deeper static analysis and optional reputation checks. Debloating is secondary and must not introduce system-package deletion in the initial release.

Phase 5 implements permission and special-access review as a read-only evidence view tied to the selected application, Android profile and device session. It explains declared permissions separately from reported grants, AppOps modes and enabled/configured access. The view does not score risk or offer device-changing actions.

Non-goals: guaranteed malware verdicts, live interception of private content, rooting, privilege escalation, stealth monitoring, remote fleet management, mandatory login, backend server, automatic app removal, full app-data backup or universal recovery.

## Decision register (2026-12-03)

| Item | Status |
| --- | --- |
| Product name SairTrace, repository sairwhat/sairtrace | Confirmed by owner |
| RustRover and Codex | Confirmed by owner |
| Rust + Tauri 2, React/TypeScript/Vite/Tailwind/shadcn; independent Rust engine | Approved direction |
| Offline/privacy/rootless-first, ADB, explainable detection, cross-platform design | Approved direction |
| Product vision; Simple/Advanced views | Tentatively accepted |
| Windows first, GitHub Releases, proposed tagline | Proposed defaults; verify at phase review |
| SQLite, Tokio, Serde, tracing, thiserror; Cargo and pnpm | Proposed implementation defaults within approved stack |
| Android minimum API, Windows minimum version/CPU, profile support, wireless rollout | Open; compatibility evidence required |
| SDK acquisition/redistribution, app signing, updater, license/business model | Open; public release blocked until resolved |
| Visual identity, accessibility targets, thresholds, retention defaults | Proposed or open as specified in respective documents |

This bundle is a planning baseline, not evidence that phases have been authorized, implemented or tested. Changes to scope or safety policy require owner review.
