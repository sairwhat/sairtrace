# SairTrace workstation design system

Status: Phase 6B redesign implementation and local component checks are complete on `feature/phase-6-threat-detection`; owner visual acceptance remains pending. The native debug build starts, but this host's screenshot and WebView inspection paths could not render page content for review. The design is a local desktop interface for read-only Android inspection, not a general-purpose web dashboard.

## Product hierarchy

- **Workspace navigation** groups Overview, App inventory, and Threat detection as current workflows. Activity Trace and History remain visibly planned/unavailable.
- **Device context** stays in the sidebar and top toolbar. It uses the current backend model hint and connection state; full serials are not rendered there.
- **Primary content** uses a consistent page heading and one main workspace. Overview favors actual inventory/scan summaries and next actions instead of implementation notes.
- **Threat detection** gives scan strategy and start/cancel controls, then stage, elapsed time, observed transfer, coverage, progressive findings, and expandable evidence. Quick, Smart and Deep budgets remain visible; Smart separates access-triage and rotating package-sample metadata.
- **Settings** exposes only working preferences and current tool facts: theme, information mode, default scan strategy, ADB version/source when checked, privacy and About.

## Modes

Simple and Advanced share all device, scan, and detection rules. Simple Mode favors ordinary-language states, next steps, concise findings, package identities, and useful status controls. Advanced Mode adds permission identifiers, AppOps/evidence provenance, rule IDs, confidence/coverage, detailed package metadata, and structured operation diagnostics. Mode never changes the command set, device target, resource budgets, or read-only behavior.

## Visual tokens and surfaces

The CSS variables named `--st-*` are semantic colors for canvas, ink/muted ink, lines, surfaces, sidebar, accent, neutral blue, warning, and danger. Light and dark palettes share these semantic roles. Theme preference is `system`, `light`, or `dark`; system mode follows `prefers-color-scheme`.

Use a compact type scale with strong page-title and section-title contrast, readable body copy, and small uppercase eyebrow labels only for navigational context. Spacing and borders should define groups; reserve tinted surfaces for selected, warning, and evidence states. Keep radii modest and avoid nested card-on-card layouts. Status must remain understandable without color alone. Controls keep visible keyboard focus and standard platform interaction patterns.

Responsive rules preserve the workstation layout at normal desktop window sizes, then collapse the sidebar/content and inventory/scan grids at narrower widths. Respect `prefers-reduced-motion`; animation must be short and functional rather than decorative. Long package IDs and diagnostics wrap rather than widening the window.

## Local preferences and data

Only allowlisted preferences are stored locally: theme (`st.theme`), information mode (`st.mode`), and default scan strategy (`st.scanStrategy`). Invalid or unavailable stored values fall back to safe defaults. Device snapshots, inventory rows, scan reports, and findings are transient and are cleared when the selected session changes. No scan history or diagnostic upload is introduced.

## Component implementation and dependency review

The application uses React, TypeScript, and Tailwind CSS 4 with local semantic `--st-*` tokens. Phase 6B adds small local `Button`, `Badge`, `Input`, `SelectControl`, and `Tabs` components in `src/components/ui/`. Select and Tabs use Radix React primitives for keyboard and focus behavior; Button, Badge, and Input keep a small SairTrace-owned API. This follows shadcn/ui's source-composition approach without treating shadcn as a runtime component library or copying its dashboard appearance. The component styles are customized for SairTrace's compact, high-contrast workstation layout.

The new runtime dependencies are `@radix-ui/react-select`, `@radix-ui/react-tabs`, and `lucide-react`; licenses were reviewed as MIT / ISC. Existing `@testing-library` dependencies remain test-only. Lucide replaces per-state ad hoc symbols. A local system-font stack (`Segoe UI Variable`, then `Segoe UI`) avoids remote fetches and an unreviewed bundled font asset.

The inventory uses a semantic table with a bounded 100-row page and a dedicated detail pane. Existing sorting/filtering needs do not justify TanStack Table or Virtual yet; performance is bounded by page size and the inventory itself. Revisit only if measured large inventory rendering becomes a bottleneck. Light, dark, and system themes use shared semantic roles; every workspace surface inherits its theme token rather than fixed white panels. Active selection, focus, warning and finding states are distinct and not expressed by color alone.

## Verification checklist

- Navigate by keyboard and confirm visible focus and a working skip link.
- Check Simple and Advanced across device, inventory, scan and settings workflows; confirm concise user guidance versus technical evidence.
- Switch light/dark/system theme and confirm persistence after restart.
- Resize across desktop and narrow layouts; confirm no clipped controls or horizontal page overflow.
- Check reduced-motion preferences.
- Confirm errors expose no serial, raw ADB output, or private app data; copy diagnostics in Advanced Mode.
- Confirm overview values come only from the current session's actual inventory or scan.

Automated component and theme-preference checks pass. A source-level calculation over the authored text and surface tokens gave a minimum contrast ratio of 4.73:1 in Light and 6.09:1 in Dark. This does not verify every rendered state; the actual native Light/Dark visual checklist remains for owner review because this host produced a black `PrintWindow` capture and no WebView controls through UI Automation.

Automated component and interaction checks can verify semantics and state transitions but do not replace visual contrast/spacing review or owner acceptance in the native WebView. Current native screenshot and live scan acceptance are recorded separately in [TESTING](TESTING.md).
