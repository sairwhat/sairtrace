import { useCallback, useState } from "react";
import { BrandMark } from "./components/BrandMark";
import { NavigationIcon, type NavigationIconName } from "./components/NavigationIcon";
import { StatePanel } from "./components/StatePanel";
import { DevicePanel } from "./components/DevicePanel";
import { ApplicationInventoryPanel } from "./components/ApplicationInventoryPanel";
import { ThreatScanPanel } from "./components/ThreatScanPanel";
import type { DeviceSessionView } from "./components/DevicePanel";

type ViewId = "overview" | "inventory" | "detection" | "trace" | "history";
type ViewingMode = "simple" | "advanced";

const views: Array<{ id: ViewId; label: string; icon: NavigationIconName }> = [
  { id: "overview", label: "Overview", icon: "overview" },
  { id: "inventory", label: "App inventory", icon: "inventory" },
  { id: "detection", label: "Threat detection", icon: "detection" },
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
      "Connect an authorized Android device for read-only connection checks and basic device details.",
    stateTitle: "Device connection is not available",
    stateDescription: "Open SairTrace on the desktop to use the native ADB connection service.",
  },
  inventory: {
    title: "App inventory",
    description:
      "Review installed packages and the information Android reports for the selected profile.",
    stateTitle: "Select a device to inspect applications",
    stateDescription: "Choose an authorized device on Overview, then return here to load its read-only inventory.",
  },
  detection: {
    title: "Threat detection",
    description: "Review deterministic, read-only indicators with their evidence and inspection coverage.",
    stateTitle: "Select a device to scan applications",
    stateDescription: "Choose an authorized device on Overview, then run a bounded scan for its selected Android profile.",
  },
  trace: {
    title: "Activity trace",
    description:
      "A bounded, user-started way to investigate unexpected behavior is planned for a later phase.",
    stateTitle: "Tracing is not available yet",
    stateDescription:
      "Connection state can be checked on Overview. Activity tracing is not implemented or running.",
  },
  history: {
    title: "History",
    description:
      "Review past scans and actions after local history is implemented.",
    stateTitle: "No history has been recorded",
    stateDescription:
      "No scan or activity history is stored. Local history is not implemented.",
  },
};

export function App() {
  const [activeView, setActiveView] = useState<ViewId>("overview");
  const [mode, setMode] = useState<ViewingMode>("simple");
  const [deviceSession, setDeviceSession] = useState<DeviceSessionView>({
    revision: null,
    selectedDeviceId: null,
  });
  const handleSessionChange = useCallback((session: DeviceSessionView) => {
    setDeviceSession((current) =>
      current.revision === session.revision && current.selectedDeviceId === session.selectedDeviceId
        ? current
        : session,
    );
  }, []);
  const sessionKey = `${deviceSession.revision ?? "none"}:${deviceSession.selectedDeviceId ?? "none"}`;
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
            <p>Device inspection requires authorization and explicit selection.</p>
          </div>
        </section>
        <p className="sidebar-version">DESKTOP · PHASE 6</p>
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
              <div hidden={activeView !== "overview"}>
                <DevicePanel
                  monitoring={activeView === "overview" || activeView === "inventory"}
                  onSessionChange={handleSessionChange}
                />
              </div>
              {activeView === "overview" ? <DeviceWorkflow /> : null}
              {activeView === "inventory" ? (
                <ApplicationInventoryPanel
                  deviceId={deviceSession.selectedDeviceId}
                  key={sessionKey}
                  mode={mode}
                  sessionRevision={deviceSession.revision}
                />
              ) : null}
              {activeView === "detection" ? (
                <ThreatScanPanel
                  deviceId={deviceSession.selectedDeviceId}
                  key={sessionKey}
                  mode={mode}
                  sessionRevision={deviceSession.revision}
                />
              ) : null}
              {activeView === "trace" || activeView === "history" ? (
                <StatePanel
                  description={currentContent.stateDescription}
                  kind={activeView === "history" ? "empty" : "unavailable"}
                  title={currentContent.stateTitle}
                />
              ) : null}
            </div>

            <aside className="support-column" aria-label="Build information">
              {mode === "advanced" ? <BuildDetails /> : <SimpleAssurances />}
            </aside>
          </div>

          <footer className="page-footer">
            <span className="footer-mark" aria-hidden="true">S</span>
            <span>Phase 6 adds bounded, explainable threat assessment. All device operations remain read-only.</span>
          </footer>
        </div>
      </main>
    </div>
  );
}

function DeviceWorkflow() {
  const steps = [
    { number: "01", title: "Confirm authorization", detail: "Select only a device you own or are permitted to inspect." },
    { number: "02", title: "Select one device", detail: "Every metadata request is bound to that current selection." },
    { number: "03", title: "Review applications", detail: "Inventory reads package metadata only; SairTrace cannot change applications." },
  ];

  return (
    <section className="workflow-card" aria-labelledby="workflow-title">
      <div className="workflow-heading">
        <div>
          <p className="eyebrow">DEVICE ACCESS</p>
          <h2 id="workflow-title">A narrow, read-only first step</h2>
        </div>
      </div>
      <p className="workflow-intro">
        SairTrace never exposes a general shell command in the desktop interface.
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
      <h2 id="assurances-title">What device access does</h2>
      <ul className="assurance-list">
        <li>
          <span className="assurance-check" aria-hidden="true">✓</span>
          <span><strong>Validates local ADB</strong><small>Uses Android SDK Platform-Tools already installed on this computer.</small></span>
        </li>
        <li>
          <span className="assurance-check" aria-hidden="true">✓</span>
          <span><strong>Checks connection state</strong><small>Ready, unauthorized, offline, and unsupported states are shown honestly.</small></span>
        </li>
        <li>
          <span className="assurance-check" aria-hidden="true">✓</span>
          <span><strong>Runs explainable screening</strong><small>No automatic verdicts, permission changes, disabling, or removal.</small></span>
        </li>
      </ul>
      <div className="card-footnote">
        <span className="footnote-dot" aria-hidden="true" />
        <span>Connection checks run only while the overview is open.</span>
      </div>
    </section>
  );
}

function BuildDetails() {
  const details = [
    { label: "Device adapter", value: "Independent Rust ADB adapter" },
    { label: "Typed desktop commands", value: "Operation-specific" },
    { label: "ADB discovery", value: "Validated SDK locations" },
    { label: "Device operations", value: "Read only, selected target" },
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
        Device labels and metadata come from the current ADB response; no sample device data is used.
      </p>
    </section>
  );
}
