import type { DeviceSnapshot } from "../deviceApi";
import type { ScanStrategy } from "../detectionApi";

export type ThemePreference = "system" | "light" | "dark";
export type ViewingModePreference = "simple" | "advanced";

export function SettingsPanel({
  theme,
  onThemeChange,
  mode,
  onModeChange,
  defaultStrategy,
  onDefaultStrategyChange,
  deviceSnapshot,
}: {
  theme: ThemePreference;
  onThemeChange: (theme: ThemePreference) => void;
  mode: ViewingModePreference;
  onModeChange: (mode: ViewingModePreference) => void;
  defaultStrategy: ScanStrategy;
  onDefaultStrategyChange: (strategy: ScanStrategy) => void;
  deviceSnapshot: DeviceSnapshot | null;
}) {
  return (
    <div className="settings-layout">
      <section className="settings-section" aria-labelledby="settings-appearance">
        <div className="settings-section-heading">
          <span className="settings-section-icon" aria-hidden="true">◐</span>
          <div><h2 id="settings-appearance">Appearance</h2><p>Choose a comfortable display for this computer.</p></div>
        </div>
        <label className="setting-row" htmlFor="theme-preference">
          <span><strong>Theme</strong><small>System follows your Windows appearance setting.</small></span>
          <select aria-label="Theme" id="theme-preference" value={theme} onChange={(event) => onThemeChange(event.currentTarget.value as ThemePreference)}>
            <option value="system">System</option><option value="light">Light</option><option value="dark">Dark</option>
          </select>
        </label>
      </section>

      <section className="settings-section" aria-labelledby="settings-workflow">
        <div className="settings-section-heading">
          <span className="settings-section-icon" aria-hidden="true">⌘</span>
          <div><h2 id="settings-workflow">Workspace</h2><p>Keep the interface at the level of detail you prefer.</p></div>
        </div>
        <label className="setting-row" htmlFor="mode-preference">
          <span><strong>Default information mode</strong><small>Advanced mode adds evidence and technical diagnostics. It does not change device access.</small></span>
          <select aria-label="Default information mode" id="mode-preference" value={mode} onChange={(event) => onModeChange(event.currentTarget.value as ViewingModePreference)}>
            <option value="simple">Simple</option><option value="advanced">Advanced</option>
          </select>
        </label>
        <label className="setting-row" htmlFor="scan-strategy-preference">
          <span><strong>Default scan strategy</strong><small>All strategies retain the same read-only safety limits. Smart is recommended.</small></span>
          <select aria-label="Default scan strategy" id="scan-strategy-preference" value={defaultStrategy} onChange={(event) => onDefaultStrategyChange(event.currentTarget.value as ScanStrategy)}>
            <option value="quick">Quick</option><option value="smart">Smart · recommended</option><option value="deep">Deep · bounded</option>
          </select>
        </label>
      </section>

      <section className="settings-section" aria-labelledby="settings-tools">
        <div className="settings-section-heading">
          <span className="settings-section-icon" aria-hidden="true">⌁</span>
          <div><h2 id="settings-tools">Android tools</h2><p>SairTrace uses tools already installed on this computer.</p></div>
        </div>
        <dl className="settings-details">
          <div><dt>ADB version</dt><dd>{deviceSnapshot?.tool.version ?? "Not checked in this session"}</dd></div>
          <div><dt>Discovered through</dt><dd>{deviceSnapshot ? sourceLabel(deviceSnapshot.tool.source) : "Not checked in this session"}</dd></div>
          <div><dt>Configuration</dt><dd>Read-only · no tool installation or SDK terms acceptance</dd></div>
        </dl>
      </section>

      <section className="settings-section" aria-labelledby="settings-privacy">
        <div className="settings-section-heading">
          <span className="settings-section-icon" aria-hidden="true">⌖</span>
          <div><h2 id="settings-privacy">Privacy and diagnostics</h2><p>Device data stays on this computer.</p></div>
        </div>
        <div className="settings-copy">
          <p>Preferences are saved locally. Scan results are held in memory for the current session and are not uploaded or added to history.</p>
          <p>Advanced diagnostics include fixed operation labels and bounded response sizes. They exclude device serials, raw ADB output, and private application data.</p>
        </div>
      </section>

      <section className="settings-section settings-about" aria-labelledby="settings-about">
        <div><h2 id="settings-about">About SairTrace</h2><p>Version 0.1.0 · local Android inspection workspace</p></div>
        <span className="about-state">Preview build</span>
      </section>
    </div>
  );
}

function sourceLabel(source: DeviceSnapshot["tool"]["source"]): string {
  switch (source) {
    case "androidHome": return "Android SDK Platform-Tools";
    case "androidSdkRoot": return "Android SDK";
    case "standardSdkLocation": return "Standard SDK location";
    default: return "Validated local installation";
  }
}
