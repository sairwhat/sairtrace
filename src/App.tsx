import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  ArrowRight,
  Boxes,
  ChevronRight,
  CircleHelp,
  Clock3,
  Command,
  Database,
  History,
  LayoutDashboard,
  LockKeyhole,
  PanelLeftClose,
  PanelLeftOpen,
  ScanLine,
  Settings2,
  ShieldCheck,
  Smartphone,
  Usb,
} from "lucide-react";
import { DevicePanel } from "./components/DevicePanel";
import { ApplicationInventoryPanel } from "./components/ApplicationInventoryPanel";
import { ThreatScanPanel } from "./components/ThreatScanPanel";
import { SettingsPanel, type InterfaceScalePreference, type ThemePreference, type ViewingModePreference } from "./components/SettingsPanel";
import { Tabs, TabsList, TabsTrigger } from "./components/ui/tabs";
import type { DeviceSessionView } from "./components/DevicePanel";
import type { DeviceMetadata, DeviceSnapshot } from "./deviceApi";
import type { ScanStrategy, ThreatScanReport } from "./detectionApi";

type ViewId = "overview" | "inventory" | "detection" | "trace" | "history" | "settings";
type InventorySummary = { count: number; deviceId: number; sessionRevision: number; userId: number };

const primaryViews: Array<{ id: ViewId; label: string; icon: typeof LayoutDashboard }> = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "inventory", label: "App inventory", icon: Boxes },
  { id: "detection", label: "Threat detection", icon: ScanLine },
];
const futureViews: Array<{ id: ViewId; label: string; icon: typeof Activity }> = [
  { id: "trace", label: "Activity trace", icon: Activity },
  { id: "history", label: "History", icon: History },
];
const titles: Record<ViewId, string> = {
  overview: "Device overview",
  inventory: "Application inventory",
  detection: "Threat detection",
  trace: "Activity trace",
  history: "History",
  settings: "Settings",
};

export function App() {
  const [activeView, setActiveView] = useState<ViewId>("overview");
  const [theme, setTheme] = useState<ThemePreference>(() => readStored("st.theme", isThemePreference, "system"));
  const [mode, setMode] = useState<ViewingModePreference>(() => readStored("st.mode", isViewingMode, "simple"));
  const [defaultStrategy, setDefaultStrategy] = useState<ScanStrategy>(() => readStored("st.scanStrategy", isScanStrategy, "smart"));
  const [interfaceScale, setInterfaceScale] = useState<InterfaceScalePreference>(() => readStored("st.interfaceScale", isInterfaceScale, "100"));
  const [collapsed, setCollapsed] = useState(false);
  const [deviceSession, setDeviceSession] = useState<DeviceSessionView>({ revision: null, selectedDeviceId: null });
  const [deviceSnapshot, setDeviceSnapshot] = useState<DeviceSnapshot | null>(null);
  const [deviceMetadata, setDeviceMetadata] = useState<DeviceMetadata | null>(null);
  const [inventorySummary, setInventorySummary] = useState<InventorySummary | null>(null);
  const [inventoryTargetPackage, setInventoryTargetPackage] = useState<string | null>(null);
  const [lastScan, setLastScan] = useState<ThreatScanReport | null>(null);

  const handleSessionChange = useCallback((session: DeviceSessionView) => {
    setDeviceSession((current) => current.revision === session.revision && current.selectedDeviceId === session.selectedDeviceId ? current : session);
  }, []);
  const handleSnapshotChange = useCallback((snapshot: DeviceSnapshot | null) => setDeviceSnapshot(snapshot), []);
  const handleInventorySummary = useCallback((summary: InventorySummary | null) => setInventorySummary(summary), []);
  const handleScanReport = useCallback((report: ThreatScanReport) => setLastScan(report), []);

  const sessionKey = `${deviceSession.revision ?? "none"}:${deviceSession.selectedDeviceId ?? "none"}`;
  const selectedDevice = deviceSession.selectedDeviceId === null
    ? null
    : deviceSnapshot?.devices.find((device) => device.id === deviceSession.selectedDeviceId) ?? null;

  useEffect(() => {
    try { window.localStorage.setItem("st.theme", theme); } catch { /* Preferences remain usable when storage is unavailable. */ }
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
    try { window.localStorage.setItem("st.mode", mode); } catch { /* Preference persistence is optional. */ }
  }, [mode]);
  useEffect(() => {
    try { window.localStorage.setItem("st.scanStrategy", defaultStrategy); } catch { /* Preference persistence is optional. */ }
  }, [defaultStrategy]);
  useEffect(() => {
    try { window.localStorage.setItem("st.interfaceScale", interfaceScale); } catch { /* Preferences remain usable when storage is unavailable. */ }
    document.documentElement.dataset.interfaceScale = interfaceScale;
  }, [interfaceScale]);
  useEffect(() => {
    setInventorySummary(null);
    setLastScan(null);
    setDeviceMetadata(null);
    setInventoryTargetPackage(null);
  }, [sessionKey]);

  const openScan = () => setActiveView(selectedDevice?.state === "ready" ? "detection" : "overview");
  const deviceLabel = selectedDevice?.modelHint || selectedDevice?.productHint || (selectedDevice ? "Android device" : "Connect a device");

  return (
    <div className={`app-shell${collapsed ? " is-collapsed" : ""}`} data-mode={mode} data-interface-scale={interfaceScale}>
      <a className="skip-link" href="#main-content">Skip to content</a>

      <aside className="sidebar" aria-label="SairTrace workspace">
        <div className="sidebar-topline">
          <a className="brand-lockup" href="#main-content" onClick={(event) => { event.preventDefault(); setActiveView("overview"); }} aria-label="SairTrace home">
            <span className="brand-glyph" aria-hidden="true"><ShieldCheck size={19} strokeWidth={1.8} /></span>
            <span className="brand-copy"><strong>SairTrace</strong><small>Android inspector</small></span>
          </a>
          <button className="icon-button collapse-button" aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"} onClick={() => setCollapsed((value) => !value)} type="button">
            {collapsed ? <PanelLeftOpen size={17} /> : <PanelLeftClose size={17} />}
          </button>
        </div>

        <div className="nav-section-label">Workspace</div>
        <nav className="primary-navigation" aria-label="Primary navigation">
          {primaryViews.map((view) => <NavigationButton key={view.id} view={view} active={activeView === view.id} onSelect={setActiveView} />)}
        </nav>

        <div className="nav-section-label nav-section-secondary">Coming later</div>
        <nav className="primary-navigation future-navigation" aria-label="Planned modules">
          {futureViews.map((view) => <NavigationButton key={view.id} view={view} active={activeView === view.id} onSelect={setActiveView} future />)}
        </nav>

        <div className="sidebar-spacer" />
        <button className="sidebar-device" onClick={() => setActiveView("overview")} type="button" aria-label={`${deviceLabel}, open device selection`}>
          <span className={`connection-indicator${selectedDevice?.state === "ready" ? " is-ready" : ""}`} aria-hidden="true" />
          <span className="sidebar-device-copy"><strong>{deviceLabel}</strong><small>{selectedDevice ? deviceStateLabel(selectedDevice.state) : "Select and authorize a device"}</small></span>
          <ChevronRight className="device-chevron" size={15} aria-hidden="true" />
        </button>
        <button className={`navigation-button settings-navigation${activeView === "settings" ? " is-active" : ""}`} aria-current={activeView === "settings" ? "page" : undefined} onClick={() => setActiveView("settings")} type="button">
          <Settings2 size={17} /><span className="navigation-label">Settings</span>
        </button>
        <div className="sidebar-foot"><span className="privacy-orb"><LockKeyhole size={12} /></span><span className="sidebar-foot-copy"><strong>Private by design</strong><small>Local · read only</small></span></div>
      </aside>

      <main className="main-content" id="main-content" tabIndex={-1}>
        <header className="topbar">
          <div className="toolbar-title">
            <div className="breadcrumb"><span>Workspace</span><span className="breadcrumb-divider" aria-hidden="true">/</span><span className="breadcrumb-current">{titles[activeView]}</span></div>
            <h1>{titles[activeView]}</h1>
          </div>
          <div className="topbar-actions">
            <button className="top-device-pill" onClick={() => setActiveView("overview")} type="button" aria-label="Switch selected device">
              <span className={`connection-indicator${selectedDevice?.state === "ready" ? " is-ready" : ""}`} aria-hidden="true" />
              <span className="top-device-copy"><strong>{deviceLabel}</strong><small>{selectedDevice ? deviceStateLabel(selectedDevice.state) : "No device selected"}</small></span>
              <ChevronRight size={14} aria-hidden="true" />
            </button>
            <Tabs className="mode-control" value={mode} onValueChange={(value) => { if (value === "simple" || value === "advanced") setMode(value); }}>
              <TabsList aria-label="Information mode"><TabsTrigger value="simple">Simple</TabsTrigger><TabsTrigger value="advanced">Advanced</TabsTrigger></TabsList>
            </Tabs>
              <button className="button-primary topbar-scan-button" onClick={openScan} type="button">
              <ScanLine size={16} /><span>{selectedDevice?.state === "ready" ? "Start scan" : "Connect device"}</span><span className="shortcut-hint"><Command size={11} />K</span>
            </button>
          </div>
        </header>

        <div className={`page-content page-content--${activeView}`}>
          <div className="content-primary">
            {activeView === "overview" ? <>
              <OverviewDashboard
                selectedDevice={selectedDevice}
                snapshot={deviceSnapshot}
                metadata={deviceMetadata}
                inventory={inventorySummary?.sessionRevision === deviceSession.revision ? inventorySummary : null}
                lastScan={lastScan?.sessionRevision === deviceSession.revision ? lastScan : null}
                onOpenInventory={() => setActiveView("inventory")}
                onOpenScan={openScan}
              />
            </> : null}
            <div hidden={activeView !== "overview"}>
              <details className="device-connection-drawer" open={deviceSession.selectedDeviceId === null}>
                <summary><span className="drawer-icon"><Usb size={16} /></span><span><strong>Manage device connections</strong><small>Refresh ADB, authorize, or switch the selected device</small></span><ChevronRight size={15} /></summary>
                <DevicePanel monitoring={activeView === "overview" || activeView === "inventory"} onSessionChange={handleSessionChange} onSnapshotChange={handleSnapshotChange} onMetadataChange={setDeviceMetadata} mode={mode} />
              </details>
            </div>
            {activeView === "inventory" ? <ApplicationInventoryPanel deviceId={deviceSession.selectedDeviceId} key={sessionKey} mode={mode} onInventorySummary={handleInventorySummary} sessionRevision={deviceSession.revision} targetPackageId={inventoryTargetPackage} /> : null}
            {activeView === "detection" ? <ThreatScanPanel deviceId={deviceSession.selectedDeviceId} key={sessionKey} mode={mode} defaultStrategy={defaultStrategy} onReport={handleScanReport} onInspectPackage={(packageId) => { setInventoryTargetPackage(packageId); setActiveView("inventory"); }} sessionRevision={deviceSession.revision} /> : null}
            {activeView === "settings" ? <SettingsPanel theme={theme} onThemeChange={setTheme} mode={mode} onModeChange={setMode} defaultStrategy={defaultStrategy} onDefaultStrategyChange={setDefaultStrategy} interfaceScale={interfaceScale} onInterfaceScaleChange={setInterfaceScale} deviceSnapshot={deviceSnapshot} /> : null}
            {activeView === "trace" || activeView === "history" ? <FutureModuleState view={activeView} /> : null}
          </div>
        </div>
        <footer className="statusbar" aria-label="Application status">
          <span className="statusbar-state"><span className={`connection-indicator${selectedDevice?.state === "ready" ? " is-ready" : ""}`} aria-hidden="true" />{selectedDevice ? deviceStateLabel(selectedDevice.state) : "Device not connected"}</span>
          <span className="statusbar-note"><LockKeyhole size={12} /> Inspection stays on this computer</span>
          <button className="statusbar-help" type="button" aria-label="About local device access" onClick={() => setActiveView("settings")}><CircleHelp size={14} /></button>
        </footer>
      </main>
    </div>
  );
}

function NavigationButton({ view, active, onSelect, future = false }: {
  view: { id: ViewId; label: string; icon: typeof LayoutDashboard };
  active: boolean;
  onSelect: (view: ViewId) => void;
  future?: boolean;
}) {
  const Icon = view.icon;
  return <button aria-current={active ? "page" : undefined} className={`navigation-button${active ? " is-active" : ""}${future ? " is-future" : ""}`} onClick={() => onSelect(view.id)} type="button" title={view.label}>
    <Icon size={17} strokeWidth={1.8} /><span className="navigation-label">{view.label}</span>{future ? <span className="navigation-note">Later</span> : null}
  </button>;
}

function OverviewDashboard({ selectedDevice, snapshot, metadata, inventory, lastScan, onOpenInventory, onOpenScan }: {
  selectedDevice: DeviceSnapshot["devices"][number] | null;
  snapshot: DeviceSnapshot | null;
  metadata: DeviceMetadata | null;
  inventory: InventorySummary | null;
  lastScan: ThreatScanReport | null;
  onOpenInventory: () => void;
  onOpenScan: () => void;
}) {
  const selected = selectedDevice?.state === "ready";
  const deviceKnown = selectedDevice !== null;
  return <section className="overview-dashboard" aria-label="Current inspection summary">
    <div className="overview-welcome">
      <div className="welcome-copy">
        <p className="section-kicker">Your device workspace</p>
        <h2>{deviceKnown ? selectedDevice?.modelHint || selectedDevice?.productHint || "Android device selected" : "Start with a device"}</h2>
        <p>{selected ? "Review what Android reports, then choose a focused scan." : deviceKnown ? "This device is not ready. Reconnect or approve USB debugging before continuing." : "Connect over USB or start a local emulator to inspect the evidence available to you."}</p>
      </div>
      {deviceKnown ? <span className="device-state-pill"><span className={`connection-indicator${selected ? " is-ready" : ""}`} />{deviceStateLabel(selectedDevice!.state)}</span> : <span className="overview-device-icon"><Smartphone size={20} /></span>}
    </div>

    <div className="overview-stats" aria-label="Session summary">
      <article className="overview-stat"><span className="stat-icon"><Boxes size={16} /></span><span className="stat-label">Profile inventory</span><strong>{inventory ? inventory.count.toLocaleString() : "—"}</strong><small>{inventory ? `Profile ${inventory.userId} · this session` : "Load packages to see the count"}</small></article>
      <article className="overview-stat"><span className="stat-icon"><ScanLine size={16} /></span><span className="stat-label">Latest scan</span><strong>{lastScan ? `${lastScan.findings.length} findings` : "No scan yet"}</strong><small>{lastScan ? `${capitalize(lastScan.strategy)} · ${lastScan.completion} · ${formatDuration(lastScan.coverage.elapsedMilliseconds)}` : "No scan result in this session"}</small></article>
      <article className="overview-stat"><span className="stat-icon"><Database size={16} /></span><span className="stat-label">Inspection coverage</span><strong>{lastScan ? `${lastScan.coverage.permissionInspected + lastScan.coverage.metadataInspected} checks` : "Not measured"}</strong><small>{lastScan ? `${lastScan.coverage.uninspectedApplications} apps not inspected · ${formatBytes(lastScan.coverage.apkTransferBytes)} transferred` : "Reported after a real scan"}</small></article>
    </div>

    <div className="overview-lower">
      <section className="overview-action-panel" aria-labelledby="quick-actions-title">
        <div className="section-heading"><div><h3 id="quick-actions-title">Inspect at your pace</h3></div><ArrowRight size={16} aria-hidden="true" /></div>
        <div className="quick-actions">
          <button className="quick-action" type="button" onClick={onOpenInventory} disabled={!selected}>
            <span className="quick-action-icon"><Boxes size={18} /></span><span><strong>Browse applications</strong><small>Names, package details and access</small></span><ChevronRight size={15} />
          </button>
          <button className="quick-action" type="button" onClick={onOpenScan} disabled={!selected}>
            <span className="quick-action-icon quick-action-icon--accent"><ScanLine size={18} /></span><span><strong>Run Smart Scan</strong><small>Balanced checks with bounded work</small></span><ChevronRight size={15} />
          </button>
        </div>
      </section>
      <section className="overview-device-summary" aria-label="Device information">
        <div className="device-summary-heading"><span className="summary-device-icon"><Smartphone size={17} /></span><div><h3>Selected device</h3><p>{selected ? "Current authorized session" : deviceKnown ? "Connection needs attention" : "No active session"}</p></div></div>
        {selectedDevice ? <dl className="device-summary-list">
          <div><dt>Model</dt><dd>{selectedDevice.modelHint || "Unavailable"}</dd></div>
          <div><dt>Product</dt><dd>{selectedDevice.productHint || "Unavailable"}</dd></div>
          <div><dt>Transport</dt><dd>{selectedDevice.transport === "usb" ? "USB" : selectedDevice.transport === "emulator" ? "Local emulator" : "Other"}</dd></div>
          <div><dt>Android</dt><dd>{metadataValue(metadata?.androidRelease)}</dd></div>
          <div><dt>API level</dt><dd>{metadataValue(metadata?.apiLevel)}</dd></div>
          <div><dt>ADB</dt><dd>{snapshot?.tool.version || "Validated"}</dd></div>
        </dl> : <div className="connection-guidance"><p><Usb size={15} /> Connect the phone with USB debugging enabled.</p><p>Unlock it and approve the debugging prompt on the device.</p><p>Only explicitly selected, authorized devices can be inspected.</p></div>}
        {deviceKnown && !metadata ? <p className="device-info-hint">Read device details in Manage device connections. Nothing is queried until requested.</p> : null}
      </section>
    </div>
    {lastScan ? <p className="overview-disclaimer"><Clock3 size={13} /> Results are limited to evidence collected in this session. Uninspected apps have no assessment.</p> : null}
  </section>;
}

function FutureModuleState({ view }: { view: "trace" | "history" }) {
  return view === "trace"
    ? <div className="future-workspace"><span className="future-icon"><Activity size={22} /></span><div><p className="section-kicker">Planned module</p><h2>Activity tracing is not available yet</h2><p>SairTrace is not collecting activity in the background.</p></div></div>
    : <div className="future-workspace"><span className="future-icon"><History size={22} /></span><div><p className="section-kicker">Planned module</p><h2>No local history is stored</h2><p>Results remain in memory for the current application session.</p></div></div>;
}

function deviceStateLabel(state: NonNullable<DeviceSnapshot>["devices"][number]["state"]): string {
  switch (state) {
    case "ready": return "Authorized · connected";
    case "unauthorized": return "Authorization needed";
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
function capitalize(value: string): string { return `${value[0].toUpperCase()}${value.slice(1)}`; }
function metadataValue(field: DeviceMetadata["androidRelease"] | undefined): string {
  if (!field) return "Not requested";
  return field.state === "available" ? field.value : "Unavailable";
}
function readStored<T extends string>(key: string, isAllowed: (value: string) => value is T, fallback: T): T {
  try { const stored = window.localStorage.getItem(key); return stored && isAllowed(stored) ? stored : fallback; } catch { return fallback; }
}
function isThemePreference(value: string): value is ThemePreference { return value === "system" || value === "light" || value === "dark"; }
function isViewingMode(value: string): value is ViewingModePreference { return value === "simple" || value === "advanced"; }
function isScanStrategy(value: string): value is ScanStrategy { return value === "quick" || value === "smart" || value === "deep"; }
function isInterfaceScale(value: string): value is InterfaceScalePreference { return value === "100" || value === "110" || value === "125" || value === "150"; }
