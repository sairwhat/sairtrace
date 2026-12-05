import type { ReactNode } from "react";

export type NavigationIconName = "overview" | "inventory" | "detection" | "trace" | "history" | "settings";

type NavigationIconProps = { name: NavigationIconName };

const paths: Record<NavigationIconName, ReactNode> = {
  overview: <><rect x="3.5" y="3.5" width="7" height="7" rx="1.4" /><rect x="13.5" y="3.5" width="7" height="7" rx="1.4" /><rect x="3.5" y="13.5" width="7" height="7" rx="1.4" /><rect x="13.5" y="13.5" width="7" height="7" rx="1.4" /></>,
  inventory: <><rect x="4" y="3.5" width="16" height="17" rx="2" /><path d="M8 8h8M8 12h8M8 16h5" /></>,
  detection: <><path d="M12 3 19 6v5.4c0 4-2.8 7.2-7 9.3-4.2-2.1-7-5.3-7-9.3V6l7-3Z" /><path d="M9 12h6M12 9v6" /></>,
  trace: <><path d="M3 12h4l2.1-5.2L13 17l2.4-5H21" /><circle cx="18.5" cy="12" r="1.1" /></>,
  history: <><path d="M4.5 8.5A8 8 0 1 1 4 14" /><path d="M4.5 4.5v4h4M12 7.5V12l3 2" /></>,
  settings: <><circle cx="12" cy="12" r="3" /><path d="m19.4 15 .1.1 1.1.9-1.1 1.9-1.3-.5a7.6 7.6 0 0 1-1.6.9l-.2 1.4h-2.2l-.3-1.4a7.6 7.6 0 0 1-1.6-.9l-1.3.5-1.1-1.9 1.1-.9a7.6 7.6 0 0 1 0-1.8l-1.1-.9L9 10.5l1.3.5a7.6 7.6 0 0 1 1.6-.9l.3-1.4h2.2l.2 1.4a7.6 7.6 0 0 1 1.6.9l1.3-.5 1.1 1.9-1.1.9a7.6 7.6 0 0 1-.1 1.7Z" /></>,
};

export function NavigationIcon({ name }: NavigationIconProps) {
  return (
    <svg
      aria-hidden="true"
      className="navigation-icon"
      fill="none"
      stroke="currentColor"
      strokeLinecap="round"
      strokeLinejoin="round"
      strokeWidth="1.7"
      viewBox="0 0 24 24"
    >
      {paths[name]}
    </svg>
  );
}
