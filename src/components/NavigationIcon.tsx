import {
  Activity,
  AppWindow,
  History,
  LayoutDashboard,
  Settings2,
  ShieldCheck,
} from "lucide-react";

export type NavigationIconName = "overview" | "inventory" | "detection" | "trace" | "history" | "settings";

type NavigationIconProps = { name: NavigationIconName };

const icons = {
  overview: LayoutDashboard,
  inventory: AppWindow,
  detection: ShieldCheck,
  trace: Activity,
  history: History,
  settings: Settings2,
} as const;

export function NavigationIcon({ name }: NavigationIconProps) {
  const Icon = icons[name];
  return <Icon aria-hidden="true" className="navigation-icon" size={17} strokeWidth={1.8} />;
}
