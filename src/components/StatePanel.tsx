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

export function StatePanel({ kind, title, description }: StatePanelProps) {
  const isError = kind === "error";
  const role = isError ? "alert" : "status";

  return (
    <section
      aria-busy={kind === "loading" ? true : undefined}
      aria-live={isError ? "assertive" : "polite"}
      className={`state-panel state-panel--${kind}`}
      role={role}
    >
      <span className="state-symbol" aria-hidden="true">
        {kind === "loading" ? <span className="state-spinner" /> : stateSymbols[kind]}
      </span>
      <div className="state-copy">
        <p className="state-label">{stateLabels[kind]}</p>
        <h2>{title}</h2>
        <p>{description}</p>
      </div>
    </section>
  );
}

const stateSymbols: Record<Exclude<StateKind, "loading">, string> = {
  empty: "—",
  unavailable: "!",
  error: "×",
};
