import { useState } from "react";
import { BrandMark } from "./components/BrandMark";
import { NavigationIcon, type NavigationIconName } from "./components/NavigationIcon";
import { StatePanel } from "./components/StatePanel";

type ViewId = "overview" | "inventory" | "trace" | "history";
type ViewingMode = "simple" | "advanced";

const views: Array<{ id: ViewId; label: string; icon: NavigationIconName }> = [
  { id: "overview", label: "Overview", icon: "overview" },
  { id: "inventory", label: "App inventory", icon: "inventory" },
  { id: "trace", label: "Activity trace", icon: "trace" },
  { id: "history", label: "History", icon: "history" },
];

const viewContent: Record<
  ViewId,
  { title: string; description: string; stateTitle: string; stateDescription: string }
> = {
  overview: {
    title: "See clearly. Decide safely.",
    description:
      "A calm workspace for understanding what is on your Android device, with every future finding tied to evidence.",
    stateTitle: "No device data is available here",
    stateDescription:
      "Device discovery and inspection are not implemented in this phase. This screen contains no scan results.",
  },
  inventory: {
    title: "App inventory",
    description:
      "Review installed apps and their details after Android device support is implemented.",
    stateTitle: "Inventory is not available yet",
    stateDescription:
      "This preview has no device connection and has not collected package information.",
  },
  trace: {
    title: "Activity trace",
    description:
      "A bounded, user-started way to investigate unexpected behavior is planned for a later phase.",
    stateTitle: "Tracing is not available yet",
    stateDescription:
      "No device is monitored by this preview. Background tracing is not implemented or running.",
  },
  history: {
    title: "History",
    description:
      "Review past scans and actions after local history is implemented.",
    stateTitle: "No history has been recorded",
    stateDescription:
      "This preview has not connected to a device or recorded device activity. Local history is not implemented.",
  },
};

export function App() {
  const [activeView, setActiveView] = useState<ViewId>("overview");
  const [mode, setMode] = useState<ViewingMode>("simple");
  const currentContent = viewContent[activeView];

  return (
    <div className="app-shell min-h-screen bg-canvas text-ink">
      <a className="skip-link" href="#main-content">
        Skip to content
      </a>

      <aside className="sidebar" aria-label="SairTrace workspace">
        <BrandMark />

        <p className="sidebar-kicker">WORKSPACE</p>
        <nav className="primary-navigation" aria-label="Primary navigation">
          {views.map((view) => (
            <button
              key={view.id}
              aria-label={view.label}
              aria-current={activeView === view.id ? "page" : undefined}
              className={`navigation-button${activeView === view.id ? " is-active" : ""}`}
              onClick={() => setActiveView(view.id)}
              title={view.label}
              type="button"
            >
              <NavigationIcon name={view.icon} />
              <span className="navigation-label">{view.label}</span>
            </button>
          ))}
        </nav>

        <div className="sidebar-spacer" />
        <section className="sidebar-note" aria-labelledby="sidebar-note-title">
          <span className="sidebar-note-mark" aria-hidden="true">
            <svg viewBox="0 0 20 20" fill="none">
              <path d="M10 2.5 16 5v4.8c0 3.4-2.5 6.1-6 7.7-3.5-1.6-6-4.3-6-7.7V5l6-2.5Z" />
              <path d="m7.2 9.9 1.8 1.8 3.8-4" />
            </svg>
          </span>
          <div>
            <h2 id="sidebar-note-title">Local by design</h2>
            <p>This shell has no device access.</p>
          </div>
        </section>
        <p className="sidebar-version">DESKTOP PREVIEW · PHASE 1</p>
      </aside>

      <main className="main-content" id="main-content" tabIndex={-1}>
        <header className="topbar">
          <p className="breadcrumb">
            <span>SAIRTRACE</span>
            <span className="breadcrumb-divider" aria-hidden="true">
              /
            </span>
            <span className="breadcrumb-current">{currentContent.title}</span>
          </p>

          <div className="topbar-actions">
            <span className="preview-badge">
              <span className="preview-badge-dot" aria-hidden="true" />
              Preview build
            </span>
            <div className="mode-control" role="group" aria-label="Viewing mode">
              <button
                aria-pressed={mode === "simple"}
                className={mode === "simple" ? "mode-button is-selected" : "mode-button"}
                onClick={() => setMode("simple")}
                type="button"
              >
                Simple
              </button>
              <button
                aria-pressed={mode === "advanced"}
                className={mode === "advanced" ? "mode-button is-selected" : "mode-button"}
                onClick={() => setMode("advanced")}
                type="button"
              >
                Advanced
              </button>
            </div>
          </div>
        </header>

        <div className="page-content">
          <header className="page-heading">
            <p className="eyebrow">PRIVATE · EXPLAINABLE · USER-CONTROLLED</p>
            <h1>{currentContent.title}</h1>
            <p>{currentContent.description}</p>
          </header>

          <div className="content-grid">
            <div className="content-primary">
              <StatePanel
                description={currentContent.stateDescription}
                kind={activeView === "history" ? "empty" : "unavailable"}
                title={currentContent.stateTitle}
              />

              {activeView === "overview" ? <PlannedWorkflow /> : null}
            </div>

            <aside className="support-column" aria-label="Build information">
              {mode === "advanced" ? <BuildDetails /> : <SimpleAssurances />}
            </aside>
          </div>

          <footer className="page-footer">
            <span className="footer-mark" aria-hidden="true">S</span>
            <span>Phase 1 interface preview. No scan or device operation has run.</span>
          </footer>
        </div>
      </main>
    </div>
  );
}

function PlannedWorkflow() {
  const steps = [
    { number: "01", title: "Choose a device", detail: "Only after you authorize and select it." },
    { number: "02", title: "Review evidence", detail: "Understand what was observed and what is unknown." },
    { number: "03", title: "Choose safely", detail: "Any device change requires your explicit consent." },
  ];

  return (
    <section className="workflow-card" aria-labelledby="workflow-title">
      <div className="workflow-heading">
        <div>
          <p className="eyebrow">THE INTENDED JOURNEY</p>
          <h2 id="workflow-title">Built around deliberate decisions</h2>
        </div>
        <span className="planned-label">Planned</span>
      </div>
      <p className="workflow-intro">
        These are product goals, not actions available in this preview.
      </p>
      <ol className="workflow-steps">
        {steps.map((step) => (
          <li key={step.number}>
            <span className="workflow-number">{step.number}</span>
            <div>
              <h3>{step.title}</h3>
              <p>{step.detail}</p>
            </div>
          </li>
        ))}
      </ol>
    </section>
  );
}

function SimpleAssurances() {
  return (
    <section className="information-card" aria-labelledby="assurances-title">
      <div className="card-heading-row">
        <span className="card-icon card-icon--teal" aria-hidden="true">
          <svg viewBox="0 0 24 24" fill="none">
            <path d="M12 3.2 19 6v5.5c0 4-2.9 7.1-7 9-4.1-1.9-7-5-7-9V6l7-2.8Z" />
            <path d="m9 12 2 2 4-4" />
          </svg>
        </span>
        <span className="eyebrow">SAFETY FIRST</span>
      </div>
      <h2 id="assurances-title">What this preview does</h2>
      <ul className="assurance-list">
        <li>
          <span className="assurance-check" aria-hidden="true">✓</span>
          <span><strong>Shows the interface</strong><small>Navigation and viewing modes work locally.</small></span>
        </li>
        <li>
          <span className="assurance-check" aria-hidden="true">✓</span>
          <span><strong>Leaves devices alone</strong><small>No ADB connection or device operation exists.</small></span>
        </li>
        <li>
          <span className="assurance-check" aria-hidden="true">✓</span>
          <span><strong>Shows no scan results</strong><small>There is no live or sample device data.</small></span>
        </li>
      </ul>
      <div className="card-footnote">
        <span className="footnote-dot" aria-hidden="true" />
        <span>Nothing is being monitored in the background.</span>
      </div>
    </section>
  );
}

function BuildDetails() {
  const details = [
    { label: "Device adapter", value: "Not implemented" },
    { label: "Registered commands", value: "None" },
    { label: "Tauri API permissions", value: "None granted" },
    { label: "Device data source", value: "None" },
  ];

  return (
    <section className="information-card build-details" aria-labelledby="build-details-title">
      <div className="card-heading-row">
        <span className="card-icon card-icon--blue" aria-hidden="true">
          <svg viewBox="0 0 24 24" fill="none">
            <path d="m8.5 8-4 4 4 4M15.5 8l4 4-4 4M14 5l-4 14" />
          </svg>
        </span>
        <span className="eyebrow">CURRENT BUILD</span>
      </div>
      <h2 id="build-details-title">Implementation details</h2>
      <dl className="detail-list">
        {details.map((detail) => (
          <div key={detail.label}>
            <dt>{detail.label}</dt>
            <dd>{detail.value}</dd>
          </div>
        ))}
      </dl>
      <p className="card-footnote build-footnote">
        These are build capabilities, not live device readings.
      </p>
    </section>
  );
}
