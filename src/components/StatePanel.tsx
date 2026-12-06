import { AlertCircle, CircleHelp, FolderOpen, LoaderCircle } from "lucide-react";
import type { LucideIcon } from "lucide-react";

export type StateKind = "empty" | "unavailable" | "loading" | "error";

type StatePanelProps = {
  kind: StateKind;
  title: string;
  description: string;
};

const stateLabels: Record<StateKind, string> = {
  empty: "No records",
  unavailable: "Not available",
  loading: "Loading",
  error: "Something went wrong",
};

const stateIcons: Record<StateKind, LucideIcon> = {
  empty: FolderOpen,
  unavailable: CircleHelp,
  loading: LoaderCircle,
  error: AlertCircle,
};

export function StatePanel({ kind, title, description }: StatePanelProps) {
  const Icon = stateIcons[kind];
  return (
    <section
      aria-busy={kind === "loading" ? true : undefined}
      aria-live={kind === "error" ? "assertive" : "polite"}
      className={`state-panel state-panel--${kind}`}
      role={kind === "error" ? "alert" : "status"}
    >
      <span className="state-symbol" aria-hidden="true">
        <Icon aria-hidden="true" className={kind === "loading" ? "state-icon is-spinning" : "state-icon"} size={22} strokeWidth={1.8} />
      </span>
      <div className="state-copy">
        <p className="state-label">{stateLabels[kind]}</p>
        <h2>{title}</h2>
        <p>{description}</p>
      </div>
    </section>
  );
}
