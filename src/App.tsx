import { useCallback, useEffect, useState } from "react";
import { BrandMark } from "./components/BrandMark";
import { NavigationIcon, type NavigationIconName } from "./components/NavigationIcon";
import { StatePanel } from "./components/StatePanel";
import { DevicePanel } from "./components/DevicePanel";
import { ApplicationInventoryPanel } from "./components/ApplicationInventoryPanel";
import { ThreatScanPanel } from "./components/ThreatScanPanel";
import { SettingsPanel, type ThemePreference, type ViewingModePreference } from "./components/SettingsPanel";
import type { DeviceSessionView } from "./components/DevicePanel";
import type { DeviceSnapshot } from "./deviceApi";
import type { ScanStrategy, ThreatScanReport } from "./detectionApi";

type ViewId = "overview" | "inventory" | "detection" | "trace" | "history" | "settings";
type InventorySummary = { count: number; deviceId: number; sessionRevision: number; userId: number };

const coreViews: Array<{ id: ViewId; label: string; icon: NavigationIconName }> = [
  { id: "overview", label: "Overview", icon: "overview" },
  { id: "inventory", label: "App inventory", icon: "inventory" },
  { id: "detection", label: "Threat detection", icon: "detection" },
];

const futureViews: Array<{ id: ViewId; label: string; icon: NavigationIconName }> = [
  { id: "trace", label: "Activity trace", icon: "trace" },
  { id: "history", label: "History", icon: "history" },
];

const viewContent: Record<ViewId, { title: string; description: string; eyebrow: string }> = {
  overview: { title: "Device overview", description: "A clear view of the selected Android device and its current inspection state.", eyebrow: "WORKSPACE / OVERVIEW" },
  inventory: { title: "Application inventory", description: "Review what Android reports for the selected profile.", eyebrow: "WORKSPACE / INVENTORY" },
  detection: { title: "Threat detection", description: "Review bounded, explainable indicators from the selected device.", eyebrow: "WORKSPACE / DETECTION" },
  trace: { title: "Activity trace", description: "This module is planned for a later phase.", eyebrow: "WORKSPACE / ACTIVITY TRACE" },
  history: { title: "History", description: "Local scan history is not available yet.", eyebrow: "WORKSPACE / HISTORY" },
  settings: { title: "Settings", description: "Set up SairTrace to work the way you prefer.", eyebrow: "PREFERENCES / SETTINGS" },
};

export function App() {
  const [activeView, setActiveView] = useState<ViewId>("overview");
  const [theme, setTheme] = useState<ThemePreference>(() => readStored("st.theme", isThemePreference, "system"));
  const [mode, setMode] = useState<ViewingModePreference>(() => readStored("st.mode", isViewingMode, "simple"));
  const [defaultStrategy, setDefaultStrategy] = useState<ScanStrategy>(() => readStored("st.scanStrategy", isScanStrategy, "smart"));
  const [deviceSession, setDeviceSession] = useState<DeviceSessionView>({ revision: null, selectedDeviceId: null });
  const [deviceSnapshot, setDeviceSnapshot] = useState<DeviceSnapshot | null>(null);
  const [inventorySummary, setInventorySummary] = useState<InventorySummary | null>(null);
  const [lastScan, setLastScan] = useState<ThreatScanReport | null>(null);

  const handleSessionChange = useCallback((session: DeviceSessionView) => {
    setDeviceSession((current) =>
      current.revision === session.revision && current.selectedDeviceId === session.selectedDeviceId ? current : session,
    );
  }, []);
  const handleSnapshotChange = useCallback((snapshot: DeviceSnapshot | null) => setDeviceSnapshot(snapshot), []);
  const handleInventorySummary = useCallback((summary: InventorySummary | null) => setInventorySummary(summary), []);
  const handleScanReport = useCallback((report: ThreatScanReport) => setLastScan(report), []);

  const sessionKey = `${deviceSession.revision ?? "none"}:${deviceSession.selectedDeviceId ?? "none"}`;
  const currentContent = viewContent[activeView];
  const selectedDevice = deviceSession.selectedDeviceId === null
    ? null
    : deviceSnapshot?.devices.find((device) => device.id === deviceSession.selectedDeviceId) ?? null;

  useEffect(() => {
    try { window.localStorage.setItem("st.theme", theme); } catch { /* Preferences remain usable if storage is blocked. */ }
    const media = typeof window.matchMedia === "function" ? window.matchMedia("(prefers-color-scheme: dark)") : null;
    const applyTheme = () => {
      document.documentElement.dataset.theme = theme === "system" ? (media?.matches ? "dark" : "light") : theme;
      document.documentElement.dataset.themePreference = theme;
    };
    applyTheme();
    media?.addEventListener?.("change", applyTheme);
    return () => media?.removeEventListener?.("change", applyTheme);
  }, [theme]);

  useEffect(() => {
    try { window.localStorage.setItem("st.mode", mode); } catch { /* Preferences remain usable if storage is blocked. */ }
  }, [mode]);

  useEffect(() => {
    try { window.localStorage.setItem("st.scanStrategy", defaultStrategy); } catch { /* Preferences remain usable if storage is blocked. */ }
  }, [defaultStrategy]);

  useEffect(() => {
    setInventorySummary(null);
    setLastScan(null);
  }, [sessionKey]);

  const openScan = () => setActiveView(deviceSession.selectedDeviceId === null ? "overview" : "detection");

  return (
    <div className="app-shell" data-mode={mode}>
      <a className="skip-link" href="#main-content">Skip to content</a>

      <aside className="sidebar" aria-label="SairTrace workspace">
        <BrandMark />
        <p className="sidebar-kicker">LOCAL SECURITY WORKSPACE</p>
        <nav className="primary-navigation" aria-label="Primary navigation">
          {coreViews.map((view) => <NavigationButton key={view.id} view={view} active={activeView === view.id} onSelect={setActiveView} />)}
        </nav>

        <p className="sidebar-kicker sidebar-kicker-secondary">MORE</p>
        <nav className="primary-navigation future-navigation" aria-label="Planned modules">
          {futureViews.map((view) => <NavigationButton key={view.id} view={view} active={activeView === view.id} onSelect={setActiveView} future />)}
        </nav>

        <div className="sidebar-spacer" />
        <button className="sidebar-device" onClick={() => setActiveView("overview")} type="button" aria-label="Open device connection">
          <span className={`connection-indicator${selectedDevice?.state === "ready" ? " is-ready" : ""}`} aria-hidden="true" />
          <span className="sidebar-device-copy">
            <strong>{selectedDevice ? selectedDevice.modelHint || "Selected Android device" : "No device selected"}</strong>
            <small>{selectedDevice ? deviceStateLabel(selectedDevice.state) : "Connect a device to begin"}</small>
          </span>
          <span className="sidebar-device-action">Switch</span>
        </button>
        <button
          className={`navigation-button settings-navigation${activeView === "settings" ? " is-active" : ""}`}
          aria-current={activeView === "settings" ? "page" : undefined}
          onClick={() => setActiveView("settings")}
          type="button"
        >
          <NavigationIcon name="settings" /><span className="navigation-label">Settings</span>
        </button>
        <p className="sidebar-version">PRIVATE · READ ONLY · LOCAL</p>
      </aside>

      <main className="main-content" id="main-content" tabIndex={-1}>
        <header className="topbar">
          <p className="breadcrumb"><span>SAIRTRACE</span><span className="breadcrumb-divider" aria-hidden="true">/</span><span className="breadcrumb-current">{currentContent.title}</span></p>
          <div className="topbar-actions">
            <button className="top-device-pill" onClick={() => setActiveView("overview")} type="button">
              <span className={`connection-indicator${selectedDevice?.state === "ready" ? " is-ready" : ""}`} aria-hidden="true" />
              <span>{selectedDevice?.modelHint ?? "Select device"}</span>
              <small>{selectedDevice ? deviceStateLabel(selectedDevice.state) : "Overview"}</small>
            </button>
            <div className="mode-control" role="group" aria-label="Information mode">
              <button aria-pressed={mode === "simple"} className={mode === "simple" ? "mode-button is-selected" : "mode-button"} onClick={() => setMode("simple")} type="button">Simple</button>
              <button aria-pressed={mode === "advanced"} className={mode === "advanced" ? "mode-button is-selected" : "mode-button"} onClick={() => setMode("advanced")} type="button">Advanced</button>
            </div>
            <button className="button-primary topbar-scan-button" onClick={openScan} type="button">
              <NavigationIcon name="detection" /><span>{deviceSession.selectedDeviceId === null ? "Connect device" : "Start scan"}</span>
            </button>
          </div>
        </header>

        <div className="page-content">
          <header className="page-heading">
            <div><p className="eyebrow">{currentContent.eyebrow}</p><h1>{currentContent.title}</h1><p>{currentContent.description}</p></div>
          </header>

          <div className="content-primary">
            <div hidden={activeView !== "overview"}>
              <DevicePanel
                monitoring={activeView === "overview" || activeView === "inventory"}
                onSessionChange={handleSessionChange}
                onSnapshotChange={handleSnapshotChange}
                mode={mode}
              />
            </div>
            {activeView === "overview" ? (
              <OverviewDashboard
                deviceSelected={deviceSession.selectedDeviceId !== null}
                inventory={inventorySummary?.sessionRevision === deviceSession.revision ? inventorySummary : null}
                lastScan={lastScan?.sessionRevision === deviceSession.revision ? lastScan : null}
                onOpenInventory={() => setActiveView("inventory")}
                onOpenScan={openScan}
              />
            ) : null}
            {activeView === "inventory" ? (
              <ApplicationInventoryPanel
                deviceId={deviceSession.selectedDeviceId}
                key={sessionKey}
                mode={mode}
                onInventorySummary={handleInventorySummary}
                sessionRevision={deviceSession.revision}
              />
            ) : null}
            {activeView === "detection" ? (
              <ThreatScanPanel
                deviceId={deviceSession.selectedDeviceId}
                key={sessionKey}
                mode={mode}
                defaultStrategy={defaultStrategy}
                onReport={handleScanReport}
                sessionRevision={deviceSession.revision}
              />
            ) : null}
            {activeView === "settings" ? (
              <SettingsPanel
                theme={theme}
                onThemeChange={setTheme}
                mode={mode}
                onModeChange={setMode}
                defaultStrategy={defaultStrategy}
                onDefaultStrategyChange={setDefaultStrategy}
                deviceSnapshot={deviceSnapshot}
              />
            ) : null}
            {activeView === "trace" || activeView === "history" ? (
              <FutureModuleState view={activeView} />
            ) : null}
          </div>

          <footer className="page-footer"><span className="footer-mark" aria-hidden="true">S</span><span>Device inspection stays local and read only. Results are limited to evidence Android exposes.</span></footer>
        </div>
      </main>
    </div>
  );
}

function NavigationButton({ view, active, onSelect, future = false }: {
  view: { id: ViewId; label: string; icon: NavigationIconName };
  active: boolean;
  onSelect: (view: ViewId) => void;
  future?: boolean;
}) {
  return (
    <button
      aria-current={active ? "page" : undefined}
      className={`navigation-button${active ? " is-active" : ""}${future ? " is-future" : ""}`}
      onClick={() => onSelect(view.id)}
      type="button"
    >
      <NavigationIcon name={view.icon} /><span className="navigation-label">{view.label}</span>
      {future ? <span className="navigation-note">Planned</span> : null}
    </button>
  );
}

function OverviewDashboard({
  deviceSelected,
  inventory,
  lastScan,
  onOpenInventory,
  onOpenScan,
}: {
  deviceSelected: boolean;
  inventory: InventorySummary | null;
  lastScan: ThreatScanReport | null;
  onOpenInventory: () => void;
  onOpenScan: () => void;
}) {
  return (
    <section className="overview-dashboard" aria-label="Current inspection summary">
      <div className="overview-section-head"><div><p className="eyebrow">AT A GLANCE</p><h2>Inspection snapshot</h2></div><span className="read-only-status"><span className="privacy-mark" aria-hidden="true">✓</span> Local and read only</span></div>
      <div className="overview-metric-grid">
        <article className="overview-metric">
          <span>Applications in loaded profile</span>
          <strong>{inventory ? inventory.count.toLocaleString() : "—"}</strong>
          <small>{inventory ? `Profile ${inventory.userId} · current session` : "Load inventory to see package count"}</small>
          <button className="button-tertiary" disabled={!deviceSelected} onClick={onOpenInventory} type="button">Open inventory <span aria-hidden="true">→</span></button>
        </article>
        <article className="overview-metric overview-metric-scan">
          <span>Most recent scan</span>
          <strong>{lastScan ? `${lastScan.findings.length} findings` : "No scan yet"}</strong>
          <small>{lastScan ? `${lastScan.strategy[0].toUpperCase()}${lastScan.strategy.slice(1)} · profile ${lastScan.userId} · ${lastScan.completion} · ${formatDuration(lastScan.coverage.elapsedMilliseconds)}` : "A completed scan will appear here during this session"}</small>
          <button className="button-tertiary" disabled={!deviceSelected} onClick={onOpenScan} type="button">{lastScan ? "Review scan" : "Start Smart Scan"} <span aria-hidden="true">→</span></button>
        </article>
        <article className="overview-metric overview-metric-coverage">
          <span>Inspection coverage</span>
          <strong>{lastScan ? `${lastScan.coverage.permissionInspected} permissions` : "Not measured"}</strong>
          <small>{lastScan ? `${lastScan.coverage.metadataInspected} metadata checks · ${lastScan.coverage.uninspectedApplications} apps uninspected` : "Coverage is reported only after a real scan"}</small>
          {lastScan ? <small className="metric-transfer">APK transfer {formatBytes(lastScan.coverage.apkTransferBytes)}</small> : null}
        </article>
      </div>
      {!deviceSelected ? <p className="overview-empty-note">Connect and authorize a device above to load inventory or start a scan.</p> : null}
    </section>
  );
}

function FutureModuleState({ view }: { view: "trace" | "history" }) {
  return view === "trace" ? (
    <StatePanel kind="unavailable" title="Activity tracing is planned" description="This module is not running in the background. No activity has been collected." />
  ) : (
    <StatePanel kind="empty" title="No local history is stored" description="Scan history is not implemented yet. Current results remain in memory for this application session." />
  );
}

function deviceStateLabel(state: NonNullable<DeviceSnapshot>["devices"][number]["state"]): string {
  switch (state) {
    case "ready": return "Authorized · connected";
    case "unauthorized": return "Waiting for authorization";
    case "offline": return "Offline";
    case "unsupported": return "Unsupported connection";
  }
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

function formatDuration(milliseconds: number): string {
  return milliseconds < 1000 ? `${milliseconds} ms` : `${(milliseconds / 1000).toFixed(1)} s`;
}

function readStored<T extends string>(key: string, isAllowed: (value: string) => value is T, fallback: T): T {
  try {
    const stored = window.localStorage.getItem(key);
    return stored && isAllowed(stored) ? stored : fallback;
  } catch {
    return fallback;
  }
}

function isThemePreference(value: string): value is ThemePreference {
  return value === "system" || value === "light" || value === "dark";
}

function isViewingMode(value: string): value is ViewingModePreference {
  return value === "simple" || value === "advanced";
}

function isScanStrategy(value: string): value is ScanStrategy {
  return value === "quick" || value === "smart" || value === "deep";
}
