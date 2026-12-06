# SairTrace workstation design system

Status: Phase 6C rebuilt the presentation on `feature/phase-6-threat-detection`. Owner visual acceptance remains pending; Phase 6 is unapproved and unmerged. The design is a compact desktop security workspace, not a web dashboard.

## Direction

- Dark is the primary theme. Light and System remain supported and use the same semantic roles.
- The shell keeps workspace navigation, the current device context, contextual actions, and application status visible without turning every task into a long scrolling page.
- Overview surfaces only values present in the current selected session. Inventory uses a bounded table and a separate detail pane. Scan setup, running progress, results, and coverage have distinct visual states.
- Simple mode keeps the primary decision and next action clear. Advanced mode adds evidence, rule IDs, provenance, technical fields, and bounded scan diagnostics. Both modes use the same Rust engine and commands.
- The interface avoids health scores, generic dashboard metrics, repeated uppercase labels, decorative safety copy, and fabricated history.

## Tokens, type, and surfaces

`src/styles.css` defines semantic `--st-*` tokens for canvas, surface levels, ink, muted ink, borders, sidebar, accent, state colors, focus, and shadows. `src/workstation.css` consumes these roles across both themes. The dark sidebar is a fixed brand surface; content, panels, menus, status, and error states follow theme tokens. Status is also expressed with text and icon shape, not color alone.

Inter Variable is self-hosted from the pinned `@fontsource-variable/inter` package. Its SIL Open Font License is included at [licenses/Inter-OFL.txt](licenses/Inter-OFL.txt). There are no remote font or image requests. The compact type scale and short labels reserve uppercase styling for rare navigational markers; page titles and section headings use ordinary sentence case.

Spacing and surface depth distinguish the page canvas, working area, and selected/evidence state. Keep borders sparse, cards shallow, and application tables dense. The inventory is paged to at most 100 rows and has an independent detail pane. Loading, empty, error, partial, and unavailable states use the same surface and status tokens. Reduced-motion and visible keyboard focus styles are supported.

## Components and libraries

`src/components/ui/` contains SairTrace-owned Button, Badge, Input, Select, and Tabs APIs. Select and Tabs compose Radix primitives for keyboard and focus handling. Lucide provides consistent icons. This follows shadcn/ui's source-composition model: the application owns the component code and styling; shadcn is not a runtime component dependency. Existing local component APIs are used instead of adding a theme framework or a second design system.

The remaining native checkbox and text-entry controls have SairTrace styling and accessible labels. Product dropdowns for profiles, filters, settings, and scan strategy use the Radix-based Select control. No dialog, tooltip, toast, or context menu has a product workflow that needs it yet; when one is introduced, use a Radix primitive with semantic tokens, keyboard dismissal, focus return, and no device data in transient notifications. Do not add unused component packages.

The inventory's existing bounded pagination and table satisfy current use. TanStack Table and Virtual were evaluated and deferred: there is no measurement showing that the current 100-row page is a rendering bottleneck. Revisit if a measured workload exceeds this bound or requires column interactions not supported by the current view.

## Navigation and workspace behavior

- The collapsible sidebar keeps Overview, App inventory, and Threat detection visible, with Activity Trace and History clearly unavailable.
- The selected-device context appears in the shell. Device connection controls remain mounted while navigating so authorization/session state is not lost. A changed session clears inventory and findings.
- Overview prioritizes the selected device, package count when loaded, latest scan when run, coverage, and guided connection steps. Scan actions stay disabled without a ready selected session.
- Inventory uses compact rows, package-name fallback, search and filters, plus contextual detail sections. Metadata and permissions remain independently loaded and errors remain attached to their own inspection.
- Threat detection distinguishes configuration, active progress, results, partial coverage, and errors. Completion does not imply complete coverage or safety.
- Settings expose only persisted preferences and validated tool facts.

## Development preview

The standalone Vite entry in `preview/` exercises disconnected and connected states, inventory details, active/completed/partial scans, findings, insufficient evidence, errors, both themes, and both information modes. It is served by `pnpm ui:preview` on loopback and built separately by `pnpm ui:preview:build` into ignored `preview-dist/`.

Preview components use only `org.example.*` fixtures and do not import device, inventory, APK, permission, or scan IPC adapters. The visible banner labels all values as synthetic. The production Tauri build uses only `index.html` and the normal `src/main.tsx` entry; `pnpm check` builds that production entry, and the verification record also checks that fixture markers are absent from `dist/`.

## Visual acceptance checklist

- Review the latest native Tauri window at a normal desktop size in Light, Dark, and System themes.
- Check the disconnected and selected-device states, profile picker, compact application table/detail pane, Advanced mode, progress, findings, partial coverage, and errors.
- Use keyboard navigation for the sidebar, tabs, and dropdowns; verify visible focus and focus return.
- Resize the window and confirm that table and detail areas scroll independently without horizontal page overflow.
- Confirm product views contain only current-session values and that the development preview warning remains visible.
- The owner accepted the Phase 6C visual direction as the design baseline on 2026-12-06. Review of the Phase 6D readability changes at native window sizes, themes and scales remains pending. Browser preview, component tests, and process startup do not count as owner acceptance.

## Phase 6D readability refinement

Phase 6D adds a locally persisted interface-size preference with 100%, 110%, 125% and 150% values. Typography, contrast, control heights, finding rows and scan coverage were revised within the accepted Phase 6C visual direction; navigation, dark-first shell, device context and status bar remain the same. Threat results put higher concern classifications first, show inventory/detail/permission/metadata coverage separately, keep budget and parser detail in Advanced Mode, and provide a direct route from a result to that package in inventory. Packages deferred or not inspected remain present and explicitly labeled.

The preference applies layout-aware CSS `zoom` to the application shell and compensates the shell's viewport width and height. It does not use a global `transform`, which would leave layout and hit-target geometry unscaled. Scale-specific responsive breakpoints account for the fact that CSS viewport media queries are evaluated independently of an element's `zoom`. The application does not set WebView2's native zoom factor. Windows continues to apply the DPI scaling reported to the native window; the preference composes with that OS scaling. The owner can choose a lower SairTrace scale when Windows scaling already makes the interface large.

Frontend tests verify all four preference values are applied and retained after a component restart. They do not validate pixel layout at every display-DPI/scale/window-size combination. Native rendered review at normal and compact sizes, both themes, and 100%/150% remains part of owner acceptance; this host's earlier WebView capture limitation is recorded in [TESTING](TESTING.md).
