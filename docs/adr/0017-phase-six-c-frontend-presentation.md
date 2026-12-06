# ADR 0017: Phase 6C frontend presentation and visual preview

Status: Proposed implementation detail; Phase 6C work authorized 2026-12-06. The owner accepted the Phase 6C visual direction as the design baseline on 2026-12-06; review of the Phase 6D readability refinement and Phase 6 acceptance remain pending. This ADR does not approve or merge Phase 6.

## Context

Phase 6B's presentation did not pass owner acceptance. Phase 6C authorized a full presentation rebuild while preserving React, TypeScript, Vite, Tauri 2, typed IPC, device/session rules, and Rust scan logic. Owner requirements include a dark-first workspace, genuine light/system themes, compact app inventory, clear scan states, accessible controls, and a preview that cannot feed synthetic values into normal device workflows.

## Alternatives

1. Preserve the page/card layout and change visual tokens only. This had already failed owner review.
2. Replace working application and scan behavior at the same time as presentation. This would expand scope and risk breaking the typed IPC and session guarantees.
3. Rebuild the shell and semantic styling around the existing feature panels, preserve their business/state logic, and isolate a separate synthetic preview entry.

## Provisional implementation choice

Use alternative 3 on the authorized feature branch. The shell is reorganized around compact navigation, persistent device context, a device-focused overview, a bounded inventory master/detail workspace, separate scan states, and working appearance/mode settings. Existing Rust contracts, typed commands, cancellation and session handling stay in the current panels.

The small local UI API uses SairTrace-owned components, Radix Select/Tabs foundations, and Lucide icons. This uses shadcn/ui's source-composition model without adding a runtime shadcn package. A locally hosted Inter Variable font is pinned and its OFL text is included. TanStack Table/Virtual are deferred because current inventory rendering is already bounded to 100 rows and no measured bottleneck justifies those dependencies.

The `preview/` entry has its own Vite configuration and uses only synthetic `org.example.*` fixtures. It does not import device or scan services, binds to loopback for development, and builds separately from the production `dist/`. The production build is checked for preview-only marker strings. The preview is a visual/test aid, never a source of production scan data.

## Consequences and review gate

- Component and CSS architecture changed substantially; the Rust scan engine and IPC schema did not.
- Radix primitives add no new dependency in Phase 6C because Select and Tabs were already present.
- The Inter font adds one pinned frontend package and an OFL notice; release notices still need normal distribution review.
- The separate preview can review common states without a phone, but does not validate native IPC or device behavior.
- Native screenshot capture was unavailable in the current desktop session. A native startup smoke and browser-preview build are recorded separately; they do not replace the owner's review of the opened native window in both themes.
- The current choice remains pending visual acceptance. The owner may request further changes before Phase 6 approval.
