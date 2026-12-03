# ADR 0001 — Desktop stack and independent core

Status: Accepted direction (owner agreed to proposed stack); Phase 0 framework/tool versions are recorded in ADR 0007. Later service and adapter versions remain undecided.

Context: Need a native desktop engine, cross-platform UI, process management and security boundaries. Alternatives considered: Qt/C++, Avalonia/.NET, Electron, Flutter and Wails.

Decision: Rust independent core; Tauri 2 thin host; React + TypeScript + Vite, Tailwind and shadcn/ui. Cargo and pnpm proposed. Prefer safe Rust and small, justified dependencies. Use typed IPC and local bundled UI.

Consequences: Native and frontend toolchains required, OS WebView variation, core reusable by CLI. Rust does not eliminate logic flaws or risks in native/external tools. Exact versions and test setup decided during Phase 0.
