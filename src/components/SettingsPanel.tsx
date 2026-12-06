import type { DeviceSnapshot } from "../deviceApi";
import type { ScanStrategy } from "../detectionApi";
import { Info, Palette, ShieldCheck, SlidersHorizontal, Wrench } from "lucide-react";
import { SelectControl } from "./ui/select";

export type ThemePreference = "system" | "light" | "dark";
export type ViewingModePreference = "simple" | "advanced";
export type InterfaceScalePreference = "100" | "110" | "125" | "150";

export function SettingsPanel({
  theme,
  onThemeChange,
  mode,
  onModeChange,
  defaultStrategy,
  onDefaultStrategyChange,
  interfaceScale,
  onInterfaceScaleChange,
  deviceSnapshot,
}: {
  theme: ThemePreference;
  onThemeChange: (theme: ThemePreference) => void;
  mode: ViewingModePreference;
  onModeChange: (mode: ViewingModePreference) => void;
  defaultStrategy: ScanStrategy;
  onDefaultStrategyChange: (strategy: ScanStrategy) => void;
  interfaceScale: InterfaceScalePreference;
  onInterfaceScaleChange: (scale: InterfaceScalePreference) => void;
  deviceSnapshot: DeviceSnapshot | null;
}) {
  return (
    <div className="settings-layout">
      <section className="settings-section" aria-labelledby="settings-appearance">
        <div className="settings-section-heading">
          <span className="settings-section-icon" aria-hidden="true"><Palette size={17} /></span>
          <div><h2 id="settings-appearance">Appearance</h2><p>Display preferences for this computer.</p></div>
        </div>
        <label className="setting-row" htmlFor="theme-preference">
          <span><strong>Theme</strong><small>System follows your Windows appearance setting.</small></span>
          <SelectControl id="theme-preference" label="Theme" value={theme} onValueChange={(value) => onThemeChange(value as ThemePreference)} options={[
            { value: "system", label: "System" }, { value: "light", label: "Light" }, { value: "dark", label: "Dark" },
          ]} />
        </label>
        <label className="setting-row" htmlFor="interface-scale-preference">
          <span><strong>Interface size</strong><small>Scales the workspace layout alongside Windows display scaling.</small></span>
          <SelectControl id="interface-scale-preference" label="Interface size" value={interfaceScale} onValueChange={(value) => onInterfaceScaleChange(value as InterfaceScalePreference)} options={[
            { value: "100", label: "100%" }, { value: "110", label: "110%" }, { value: "125", label: "125%" }, { value: "150", label: "150%" },
          ]} />
        </label>
      </section>

      <section className="settings-section" aria-labelledby="settings-workflow">
        <div className="settings-section-heading">
          <span className="settings-section-icon" aria-hidden="true"><SlidersHorizontal size={17} /></span>
          <div><h2 id="settings-workflow">Workspace</h2><p>Choose your default level of detail and scan.</p></div>
        </div>
        <label className="setting-row" htmlFor="mode-preference">
          <span><strong>Default information mode</strong><small>Advanced mode adds technical evidence without changing device access.</small></span>
          <SelectControl id="mode-preference" label="Default information mode" value={mode} onValueChange={(value) => onModeChange(value as ViewingModePreference)} options={[
            { value: "simple", label: "Simple" }, { value: "advanced", label: "Advanced" },
          ]} />
        </label>
        <label className="setting-row" htmlFor="scan-strategy-preference">
          <span><strong>Default scan strategy</strong><small>Smart balances targeted checks with rotating metadata coverage.</small></span>
          <SelectControl id="scan-strategy-preference" label="Default scan strategy" value={defaultStrategy} onValueChange={(value) => onDefaultStrategyChange(value as ScanStrategy)} options={[
            { value: "quick", label: "Quick" }, { value: "smart", label: "Smart — recommended" }, { value: "deep", label: "Deep — bounded" },
          ]} />
        </label>
      </section>

      <section className="settings-section" aria-labelledby="settings-tools">
        <div className="settings-section-heading">
          <span className="settings-section-icon" aria-hidden="true"><Wrench size={17} /></span>
          <div><h2 id="settings-tools">Android tools</h2><p>Tools remain under your control.</p></div>
        </div>
        <dl className="settings-details">
          <div><dt>ADB version</dt><dd>{deviceSnapshot?.tool.version ?? "Not checked in this session"}</dd></div>
          <div><dt>Discovered through</dt><dd>{deviceSnapshot ? sourceLabel(deviceSnapshot.tool.source) : "Not checked in this session"}</dd></div>
          <div><dt>Configuration</dt><dd>Read only · no tool installation or SDK terms acceptance</dd></div>
        </dl>
      </section>

      <section className="settings-section" aria-labelledby="settings-privacy">
        <div className="settings-section-heading">
          <span className="settings-section-icon" aria-hidden="true"><ShieldCheck size={17} /></span>
          <div><h2 id="settings-privacy">Privacy</h2><p>Device data stays on this computer.</p></div>
        </div>
        <div className="settings-copy">
          <p>Preferences are saved locally. Scan results remain in memory for the current session and are not uploaded or added to history.</p>
          <p>Advanced diagnostics omit device serials, raw ADB output, and private application data.</p>
        </div>
      </section>

      <section className="settings-section settings-about" aria-labelledby="settings-about">
        <div className="settings-about-heading"><Info size={18} aria-hidden="true" /><div><h2 id="settings-about">About SairTrace</h2><p>Version 0.1.0 · local Android inspection workspace</p></div></div>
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
