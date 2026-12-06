import { useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Boxes,
  ChevronDown,
  ChevronRight,
  CircleAlert,
  CircleHelp,
  Database,
  History,
  LayoutDashboard,
  LockKeyhole,
  Moon,
  ScanLine,
  Search,
  Settings2,
  Shield,
  ShieldCheck,
  Smartphone,
  Sun,
  Usb,
} from "lucide-react";

type PreviewState = "disconnected" | "connected" | "inventory" | "active" | "complete" | "partial" | "findings" | "insufficient" | "error";
type View = "Overview" | "App inventory" | "Threat detection" | "Activity trace" | "History" | "Settings";
type Application = { name: string; packageId: string; kind: string; launcher: string; state: string; icon: string; description: string };

const stateOptions: Array<{ value: PreviewState; label: string; view: View }> = [
  { value: "disconnected", label: "Disconnected device", view: "Overview" },
  { value: "connected", label: "Connected device", view: "Overview" },
  { value: "inventory", label: "Populated inventory and details", view: "App inventory" },
  { value: "active", label: "Active Smart Scan", view: "Threat detection" },
  { value: "complete", label: "Completed scan", view: "Threat detection" },
  { value: "partial", label: "Partial scan", view: "Threat detection" },
  { value: "findings", label: "Concerning review indicators", view: "Threat detection" },
  { value: "insufficient", label: "Insufficient evidence", view: "Threat detection" },
  { value: "error", label: "Error state", view: "App inventory" },
];
const applications: Application[] = [
  { name: "Sample Notes", packageId: "org.example.notes", kind: "Third-party", launcher: "Visible", state: "Inspected", icon: "N", description: "Ordinary sample application with a launcher activity." },
  { name: "Sample Reader", packageId: "org.example.reader", kind: "Third-party", launcher: "Visible", state: "Partial", icon: "R", description: "Synthetic package with a partial metadata response." },
  { name: "Sample Background Service", packageId: "org.example.service", kind: "System", launcher: "Not visible", state: "Not inspected", icon: "S", description: "Background component in a benign fixture." },
  { name: "Sample Utility", packageId: "org.example.utility", kind: "Third-party", launcher: "Unknown", state: "Not inspected", icon: "U", description: "Package visibility was unavailable in this synthetic case." },
  { name: "Sample Calendar", packageId: "org.example.calendar", kind: "Third-party", launcher: "Visible", state: "Inspected", icon: "C", description: "Synthetic application with ordinary package metadata." },
  { name: "Sample Clock", packageId: "org.example.clock", kind: "System", launcher: "Visible", state: "Inspected", icon: "◷", description: "Benign system-style sample; labels and icons are fixture assets." },
  { name: "Sample Store", packageId: "org.example.store", kind: "Third-party", launcher: "Visible", state: "Partial", icon: "↗", description: "A partial inspection leaves inaccessible fields unknown." },
  { name: "Sample Framework Helper", packageId: "org.example.frameworkhelper", kind: "System", launcher: "Not visible", state: "Not inspected", icon: "F", description: "System packages may legitimately have no launcher activity." },
];

export function PreviewApp() {
  const [previewState, setPreviewState] = useState<PreviewState>(initialPreviewState);
  const [view, setView] = useState<View>(() => stateOptions.find((option) => option.value === previewStateFromUrl())?.view ?? "App inventory");
  const [theme, setTheme] = useState<"light" | "dark">(initialTheme);
  const [mode, setMode] = useState<"Simple" | "Advanced">("Simple");
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState(applications[0]);
  const state = stateOptions.find((option) => option.value === previewState)!;
  const filtered = useMemo(() => applications.filter((app) => `${app.name} ${app.packageId}`.toLowerCase().includes(query.toLowerCase())), [query]);
  const connected = previewState !== "disconnected";

  return <div className="preview-stage" data-theme={theme}>
    <div className="preview-banner"><span><CircleAlert size={14} /> Development preview · synthetic fixture data</span><strong>Never reads ADB and is not present in the desktop build</strong></div>
    <div className="app-shell">
      <aside className="sidebar" aria-label="Preview workspace">
        <div className="sidebar-topline"><a className="brand-lockup" href="#preview" onClick={(event) => event.preventDefault()}><span className="brand-glyph"><ShieldCheck size={19} /></span><span className="brand-copy"><strong>SairTrace</strong><small>Android inspector</small></span></a></div>
        <div className="nav-section-label">Workspace</div>
        <nav className="primary-navigation" aria-label="Preview navigation">
          <NavButton label="Overview" icon={LayoutDashboard} view={view} setView={setView} />
          <NavButton label="App inventory" icon={Boxes} view={view} setView={setView} />
          <NavButton label="Threat detection" icon={ScanLine} view={view} setView={setView} />
        </nav>
        <div className="nav-section-label nav-section-secondary">Coming later</div>
        <nav className="primary-navigation"><NavButton label="Activity trace" icon={Activity} view={view} setView={setView} /><NavButton label="History" icon={History} view={view} setView={setView} /></nav>
        <div className="sidebar-spacer" />
        <button className="sidebar-device" onClick={() => setView("Overview")}><span className={`connection-indicator${connected ? " is-ready" : ""}`} /><span className="sidebar-device-copy"><strong>{connected ? "Sample Android device" : "No device selected"}</strong><small>{connected ? "Authorized · connected" : "Select and authorize a device"}</small></span><ChevronRight size={15} /></button>
        <button className={`navigation-button${view === "Settings" ? " is-active" : ""}`} onClick={() => setView("Settings")}><Settings2 size={17} /><span className="navigation-label">Settings</span></button>
        <div className="sidebar-foot"><span className="privacy-orb"><LockKeyhole size={12} /></span><span className="sidebar-foot-copy"><strong>Private by design</strong><small>Local · read only</small></span></div>
      </aside>
      <main className="main-content">
        <header className="topbar">
          <div className="toolbar-title"><div className="breadcrumb"><span>Workspace</span><span>/</span><span>{view}</span></div><h1>{view}</h1></div>
          <div className="topbar-actions">
            <button className="top-device-pill" onClick={() => setView("Overview")}><span className={`connection-indicator${connected ? " is-ready" : ""}`} /><span className="top-device-copy"><strong>{connected ? "Sample Android device" : "Connect a device"}</strong><small>{connected ? "Authorized · connected" : "No device selected"}</small></span><ChevronDown size={14} /></button>
            <div className="mode-control"><div className="st-tabs-list"><button className={`st-tabs-trigger${mode === "Simple" ? " is-preview-active" : ""}`} onClick={() => setMode("Simple")}>Simple</button><button className={`st-tabs-trigger${mode === "Advanced" ? " is-preview-active" : ""}`} onClick={() => setMode("Advanced")}>Advanced</button></div></div>
            <button className="button-primary topbar-scan-button" onClick={() => setView(connected ? "Threat detection" : "Overview")}><ScanLine size={15} /><span>{connected ? "Start scan" : "Connect device"}</span></button>
          </div>
        </header>
        <div className="page-content">
          <div className="preview-controls">
            <label>Review state<select value={previewState} onChange={(event) => { const next = stateOptions.find((item) => item.value === event.currentTarget.value)!; setPreviewState(next.value); setView(next.view); }}>
              {stateOptions.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
            </select></label>
            <button className="button-secondary preview-theme-toggle" onClick={() => setTheme(theme === "dark" ? "light" : "dark")}>{theme === "dark" ? <Sun size={14} /> : <Moon size={14} />}{theme === "dark" ? "Light theme" : "Dark theme"}</button>
            <span className="preview-state-copy">{state.label}</span>
          </div>
          <div className="content-primary">
            {view === "Overview" ? <PreviewOverview connected={connected} state={previewState} setView={setView} /> : null}
            {view === "App inventory" ? <PreviewInventory applications={filtered} selected={selected} onSelect={setSelected} query={query} setQuery={setQuery} mode={mode} error={previewState === "error"} /> : null}
            {view === "Threat detection" ? <PreviewScan state={previewState} mode={mode} /> : null}
            {view === "Activity trace" || view === "History" ? <div className="future-workspace"><span className="future-icon">{view === "History" ? <History size={22} /> : <Activity size={22} />}</span><div><p className="section-kicker">PLANNED MODULE</p><h2>{view === "History" ? "No local history is stored" : "Activity tracing is not available yet"}</h2><p>No background activity collection is running.</p></div></div> : null}
            {view === "Settings" ? <PreviewSettings theme={theme} setTheme={setTheme} mode={mode} setMode={setMode} /> : null}
          </div>
        </div>
        <footer className="statusbar"><span className="statusbar-state"><span className={`connection-indicator${connected ? " is-ready" : ""}`} />{connected ? "Authorized · connected" : "Device not connected"}</span><span className="statusbar-note"><LockKeyhole size={12} /> Synthetic preview · no device access</span><span className="statusbar-help"><CircleHelp size={14} /></span></footer>
      </main>
    </div>
  </div>;
}

function NavButton({ label, icon: Icon, view, setView }: { label: View; icon: typeof LayoutDashboard; view: View; setView: (view: View) => void }) {
  return <button className={`navigation-button${view === label ? " is-active" : ""}`} aria-current={view === label ? "page" : undefined} onClick={() => setView(label)} type="button"><Icon size={17} /><span className="navigation-label">{label}</span></button>;
}

function PreviewOverview({ connected, state, setView }: { connected: boolean; state: PreviewState; setView: (view: View) => void }) {
  return <section className="overview-dashboard">
    <div className="overview-welcome"><div className="welcome-copy"><p className="section-kicker">YOUR DEVICE WORKSPACE</p><h2>{connected ? "Sample Android device" : "Start with a device"}</h2><p>{connected ? "Review reported package data and bounded scan coverage." : "Connect over USB or start a local emulator to inspect available evidence."}</p></div>{connected ? <span className="device-state-pill"><span className="connection-indicator is-ready" />Authorized · connected</span> : <span className="overview-device-icon"><Smartphone size={20} /></span>}</div>
    <div className="overview-stats"><Metric icon={Boxes} label="Profile inventory" value={connected ? "475" : "—"} note={connected ? "Primary profile · synthetic" : "Load packages to see the count"} /><Metric icon={ScanLine} label="Latest scan" value={state === "complete" ? "2 findings" : "Not run"} note={state === "complete" ? "Smart · partial · synthetic" : "No result in this preview state"} /><Metric icon={Database} label="Inspection coverage" value={state === "complete" ? "15 checks" : "—"} note={state === "complete" ? "460 packages uninspected" : "Reported after a real scan"} /></div>
    <div className="overview-lower"><section className="overview-action-panel"><div className="section-heading"><div><p className="section-kicker">NEXT STEP</p><h3>Inspect at your pace</h3></div><ArrowRight size={16} /></div><div className="quick-actions"><button className="quick-action" disabled={!connected} onClick={() => setView("App inventory")}><span className="quick-action-icon"><Boxes size={18} /></span><span><strong>Browse applications</strong><small>Package details and access</small></span><ChevronRight size={15} /></button><button className="quick-action" disabled={!connected} onClick={() => setView("Threat detection")}><span className="quick-action-icon quick-action-icon--accent"><ScanLine size={18} /></span><span><strong>Run Smart Scan</strong><small>Balanced checks with bounded work</small></span><ChevronRight size={15} /></button></div></section><section className="overview-device-summary"><div className="device-summary-heading"><span className="summary-device-icon"><Smartphone size={17} /></span><div><h3>Selected device</h3><p>{connected ? "Synthetic profile 0" : "No active session"}</p></div></div>{connected ? <dl className="device-summary-list"><div><dt>Model</dt><dd>Demo Android handset</dd></div><div><dt>Android</dt><dd>13 · API 33</dd></div><div><dt>Transport</dt><dd>USB sample</dd></div><div><dt>Profile</dt><dd>Primary · user 0</dd></div></dl> : <div className="connection-guidance"><p><Usb size={15} /> Connect phone with USB debugging enabled.</p><p>Approve the prompt on the unlocked device.</p><p>Select only a device you are authorized to inspect.</p></div>}</section></div>
  </section>;
}

function Metric({ icon: Icon, label, value, note }: { icon: typeof Boxes; label: string; value: string; note: string }) {
  return <article className="overview-stat"><span className="stat-icon"><Icon size={16} /></span><span className="stat-label">{label}</span><strong>{value}</strong><small>{note}</small></article>;
}

function PreviewInventory({ applications: rows, selected, onSelect, query, setQuery, mode, error }: {
  applications: Application[]; selected: Application; onSelect: (application: Application) => void; query: string; setQuery: (value: string) => void; mode: string; error: boolean;
}) {
  return <section className="inventory-card">
    <header className="inventory-header"><div><p className="eyebrow">SYNTHETIC INVENTORY</p><h2>Installed applications</h2><p>Master list with contextual details for the selected profile.</p></div><div className="inventory-actions"><button className="button-secondary">Refresh profiles</button></div></header>
    {error ? <section className="operation-error" role="alert"><span className="operation-error-mark">!</span><div className="operation-error-content"><h3>Inventory could not be refreshed</h3><p>Sample response unavailable. Existing details remain in this preview only.</p><div className="operation-error-guidance"><span>Next step: return to a connected state and try again.</span></div></div></section> : null}
    <div className="inventory-profile-row"><label htmlFor="preview-profile">Android profile</label><select id="preview-profile"><option>Primary profile · user 0</option><option>Work profile · user 10</option></select><span className="st-badge st-badge--accent">475 packages · demo</span></div>
    <div className="inventory-filters"><label><span>Search applications</span><span className="preview-search"><Search size={14} /><input value={query} onChange={(event) => setQuery(event.currentTarget.value)} placeholder="Name or package ID" type="search" /></span></label><label><span>Application type</span><select><option>All types</option><option>System</option><option>Third-party</option></select></label><label><span>Launcher activity</span><select><option>All states</option><option>Visible</option><option>Not visible</option></select></label><label><span>Sort by</span><select><option>Name · A to Z</option><option>Package ID · A to Z</option></select></label></div>
    <div className="inventory-results-heading">{rows.length} shown from 475 packages · profile 0 · synthetic data</div>
    <div className="inventory-layout"><div className="inventory-table-wrap"><table className="inventory-table"><thead><tr><th>Application</th><th>Type</th><th>Launcher</th></tr></thead><tbody>{rows.map((app) => <tr key={app.packageId} className={selected.packageId === app.packageId ? "is-selected" : ""}><th><button className="application-row-select" onClick={() => onSelect(app)}><span className="preview-app-avatar">{app.icon}</span><span className="preview-app-copy"><strong>{app.name}</strong><small>{app.packageId}</small></span></button></th><td><span className={`st-badge${app.kind === "Third-party" ? " st-badge--accent" : ""}`}>{app.kind}</span></td><td><span className="st-badge">{app.launcher}</span></td></tr>)}</tbody></table></div>
      <aside className="application-details"><p className="eyebrow">PACKAGE DETAILS · SYNTHETIC</p><div className="preview-detail-identity"><span className="preview-detail-avatar">{selected.icon}</span><div><h3>{selected.name}</h3><p className="application-detail-package">{selected.packageId}</p></div></div><div className="preview-detail-actions"><button className="button-secondary">Read APK metadata</button><button className="button-secondary">Inspect permissions</button></div><div className="preview-detail-tabs"><button className="is-selected">Summary</button><button>Permissions</button><button>Metadata</button></div><p className="preview-detail-description">{selected.description}</p><dl className="detail-list"><div><dt>Profile</dt><dd>Primary · user 0</dd></div><div><dt>Application type</dt><dd>{selected.kind}</dd></div><div><dt>Version</dt><dd>2.4.1 · fixture</dd></div><div><dt>Launcher</dt><dd>{selected.launcher}</dd></div><div><dt>Inspection</dt><dd>{selected.state}</dd></div><div><dt>Evidence</dt><dd>Package manager</dd></div></dl>{mode === "Advanced" ? <div className="preview-advanced"><h4>Technical evidence · synthetic</h4><p><code>android.permission.INTERNET</code> · requested · grant unavailable</p><p><code>SAIRTRACE-SAMPLE-001/v1</code> · limited confidence</p><small>Fixture data only. No device was queried.</small></div> : <p className="application-detail-note">Information comes from the selected profile. Unknown means SairTrace could not confirm a value.</p>}</aside>
    </div>
  </section>;
}

function PreviewScan({ state, mode }: { state: PreviewState; mode: string }) {
  const active = state === "active";
  const partial = state === "partial" || state === "insufficient";
  const showFinding = state === "findings" || state === "partial";
  const classification = state === "insufficient" ? "Insufficient evidence" : state === "findings" ? "Review suggested" : "No concerning findings";
  return <section className="inventory-card threat-scan-card">
    <header className="inventory-header"><div><p className="eyebrow">BOUNDED SECURITY REVIEW</p><h2>Smart Scan</h2><p>Deterministic indicators from collected Android evidence. Not a malware verdict.</p></div><div className="inventory-actions">{active ? <button className="button-secondary">Cancel scan</button> : null}<button className="button-primary">{active ? "Scanning…" : "Run Smart Scan"}</button></div></header>
    <div className="inventory-profile-row"><label>Profile</label><select><option>Primary profile · user 0</option></select><label className="scan-strategy-select"><span>Strategy</span><select><option>Smart · recommended</option></select></label></div>
    {active ? <div className="scan-progress"><div className="scan-progress-heading"><strong>Inspecting selected packages</strong><span>7 of 16</span></div><progress max="16" value="7" /><p className="scan-live-metrics">Elapsed 14.2 s · APK transfer 32.4 MiB · synthetic preview</p><p>Current package: org.example.reader</p><p>Progressive findings: 1. Results update as checks complete.</p></div> : null}
    {!active ? <section className="scan-summary"><div className="scan-summary-heading"><div><p className="eyebrow">{partial ? "PARTIAL RESULT · SYNTHETIC" : "COMPLETED RESULT · SYNTHETIC"}</p><h3>475 applications in profile 0</h3><p>Scan completion does not imply complete inspection coverage.</p></div><strong>28.4 s</strong></div><div className="scan-stat-grid"><Stat value={showFinding ? "1" : "0"} label={classification} /><Stat value="12" label="Permission checks" /><Stat value="3" label="APK metadata" /><Stat value={partial ? "15" : "0"} label="Partial results" /><Stat value="2" label="Failed sections" /><Stat value="460" label="Not inspected" /></div><p className="inventory-coverage-note">Transfer: 256 MiB · per-package cap reached for 1 package · aggregate cap 256 MiB · synthetic demonstration values</p></section> : null}
    {showFinding ? <section className="scan-findings"><div className="scan-section-heading"><h3>Review indicators</h3><span className="st-badge st-badge--warning">{classification}</span></div><article className="finding-card finding-card--reviewSuggested"><div className="finding-card-heading"><div><strong>Multiple concealment indicators need review</strong><code>org.example.sample.hidden</code></div><span>Review suggested</span></div><p>The synthetic fixture combines a blank label with a fully transparent icon. This is a review cue, not proof of malicious behavior.</p>{mode === "Advanced" ? <details open><summary>Rule and evidence</summary><p><code>SAIRTRACE-IDENTITY-001/v1</code> · Limited confidence · synthetic fixture evidence</p><ul className="scan-evidence-list"><li>Blank label · APK resources · synthetic</li><li>Transparent icon · bounded extraction · synthetic</li><li>Launcher visibility found · Android package manager · synthetic</li></ul></details> : <p className="finding-reassurance">A review indicator is not a malware verdict.</p>}</article></section> : null}
    {partial ? <p className="inventory-notice"><AlertTriangle size={13} /> Some sections are unavailable. Unknown information is not treated as denied or safe.</p> : null}
    {state === "error" ? <section className="operation-error" role="alert"><span className="operation-error-mark">!</span><div className="operation-error-content"><h3>Scan could not start</h3><p>Sample backend unavailable. This state demonstrates the interface only.</p></div></section> : null}
  </section>;
}
function Stat({ value, label }: { value: string; label: string }) { return <div className="scan-stat"><span>{value}</span><small>{label}</small></div>; }

function previewStateFromUrl(): PreviewState {
  const value = new URLSearchParams(window.location.search).get("state");
  return stateOptions.some((option) => option.value === value) ? value as PreviewState : "inventory";
}
function initialPreviewState(): PreviewState { return previewStateFromUrl(); }
function initialTheme(): "light" | "dark" { return new URLSearchParams(window.location.search).get("theme") === "light" ? "light" : "dark"; }

function PreviewSettings({ theme, setTheme, mode, setMode }: { theme: string; setTheme: (value: "light" | "dark") => void; mode: string; setMode: (value: "Simple" | "Advanced") => void }) {
  return <div className="settings-layout"><section className="settings-section"><div className="settings-section-heading"><span className="settings-section-icon"><Sun size={17} /></span><div><h2>Appearance</h2><p>Local display preferences</p></div></div><label className="setting-row"><span><strong>Theme</strong><small>Choose Light, Dark or follow the system.</small></span><select value={theme} onChange={(event) => setTheme(event.currentTarget.value as "light" | "dark")}><option value="dark">Dark</option><option value="light">Light</option></select></label></section><section className="settings-section"><div className="settings-section-heading"><span className="settings-section-icon"><Settings2 size={17} /></span><div><h2>Workspace</h2><p>Information density and scan defaults</p></div></div><label className="setting-row"><span><strong>Information mode</strong><small>Advanced adds technical evidence.</small></span><select value={mode} onChange={(event) => setMode(event.currentTarget.value as "Simple" | "Advanced")}><option>Simple</option><option>Advanced</option></select></label><label className="setting-row"><span><strong>Default scan</strong><small>Recommended balance of breadth and depth.</small></span><span className="st-badge st-badge--accent">Smart</span></label></section><section className="settings-section"><div className="settings-section-heading"><span className="settings-section-icon"><Shield size={17} /></span><div><h2>Privacy</h2><p>Local device inspection</p></div></div><div className="settings-copy"><p>Device data stays on this computer. This preview uses synthetic fixtures and has no device connection.</p></div></section></div>;
}
