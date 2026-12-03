# ADR 0008 — Phase 1 shell and design system

Status: Proposed implementation details; Phase 1 is authorized and owner acceptance is pending.

Context: The project needs a desktop shell that can be reviewed before device access exists. Phase 1 must provide working navigation and Simple/Advanced presentation while avoiding invented device state. Keyboard and responsive behavior need local tests without a browser service or backend.

Decision: Use the existing React, TypeScript and Tailwind stack with CSS custom properties for design tokens and local React state for shell navigation and viewing mode. Reusable semantic panels represent empty, unavailable, loading and error states; only unavailable/empty states appear in this device-free shell. Keep Tauri API permissions empty. Add `@testing-library/react`, `@testing-library/dom`, `@testing-library/user-event` and `jsdom` as pinned development-only dependencies to exercise accessible DOM interactions. Do not add a component or icon package.

Consequences: The interface is usable and responsive without a device backend; its palette and placeholder identity remain provisional. JSDOM verifies semantics and keyboard interactions but does not perform visual layout or screen-reader testing. The native window is configured for 1180×760 with 720×480 minimum logical dimensions; native resize behavior and CSS breakpoints are checked locally. Visual identity and broader accessibility review remain open.
