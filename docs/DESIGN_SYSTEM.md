# SairTrace workstation design system

Status: Phase 6A implementation and local checks complete; owner visual acceptance pending. The design is a local desktop interface for read-only Android inspection, not a general-purpose web dashboard.

## Product hierarchy

- **Workspace navigation** groups Overview, App inventory, and Threat detection as current workflows. Activity Trace and History remain visibly planned/unavailable.
- **Device context** stays in the sidebar and top toolbar. It uses the current backend model hint and connection state; full serials are not rendered there.
- **Primary content** uses a consistent page heading and one main workspace. Overview favors actual inventory/scan summaries and next actions instead of implementation notes.
- **Threat detection** gives scan strategy and start/cancel controls, then stage, elapsed time, observed transfer, coverage, progressive findings, and expandable evidence.
- **Settings** exposes only working preferences and current tool facts: theme, information mode, default scan strategy, ADB version/source when checked, privacy and About.

## Modes

Simple and Advanced share all device, scan, and detection rules. Simple Mode favors ordinary-language states, next steps, plain findings, and limited technical detail. Advanced Mode adds permission identifiers, AppOps/evidence provenance, rule IDs, confidence/coverage and structured operation diagnostics. Mode never changes the command set, device target, resource budgets, or read-only behavior.

## Visual tokens and surfaces

The CSS variables named `--st-*` are semantic colors for canvas, ink/muted ink, lines, surfaces, sidebar, accent, neutral blue, warning, and danger. Light and dark palettes share these semantic roles. Theme preference is `system`, `light`, or `dark`; system mode follows `prefers-color-scheme`.

Use a compact type scale with strong page-title and section-title contrast, readable body copy, and small uppercase eyebrow labels only for navigational context. Spacing and borders should define groups; reserve tinted surfaces for selected, warning, and evidence states. Keep radii modest and avoid nested card-on-card layouts. Status must remain understandable without color alone. Controls keep visible keyboard focus and standard platform interaction patterns.

Responsive rules preserve the workstation layout at normal desktop window sizes, then collapse the sidebar/content and inventory/scan grids at narrower widths. Respect `prefers-reduced-motion`; animation must be short and functional rather than decorative. Long package IDs and diagnostics wrap rather than widening the window.

## Local preferences and data

Only allowlisted preferences are stored locally: theme (`st.theme`), information mode (`st.mode`), and default scan strategy (`st.scanStrategy`). Invalid or unavailable stored values fall back to safe defaults. Device snapshots, inventory rows, scan reports, and findings are transient and are cleared when the selected session changes. No scan history or diagnostic upload is introduced.

## Component implementation and dependency audit

The repository uses React, TypeScript, Tailwind CSS 4, and local CSS design tokens. The dependency tree and component directory contain no shadcn/ui package or generated shadcn components, despite the supplied request describing shadcn/ui as an existing part of the stack. Phase 6A therefore uses accessible local React components and native form controls styled with existing project CSS; it adds no UI dependency. This keeps the current bundle and license surface unchanged. If shadcn/ui is wanted later, approve and review its integration separately instead of treating it as already installed.

## Verification checklist

- Navigate by keyboard and confirm visible focus and a working skip link.
- Check Simple and Advanced across device, inventory, scan and settings workflows.
- Switch light/dark/system theme and confirm persistence after restart.
- Resize across desktop and narrow layouts; confirm no clipped controls or horizontal page overflow.
- Check reduced-motion preferences.
- Confirm errors expose no serial, raw ADB output, or private app data; copy diagnostics in Advanced Mode.
- Confirm overview values come only from the current session's actual inventory or scan.
