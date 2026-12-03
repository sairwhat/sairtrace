// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { StatePanel, type StateKind } from "./StatePanel";

afterEach(cleanup);

describe("StatePanel", () => {
  it.each([
    ["empty", "No records", "status", "polite"],
    ["unavailable", "Not available", "status", "polite"],
    ["loading", "Loading", "status", "polite"],
    ["error", "Something went wrong", "alert", "assertive"],
  ] as const)("announces the %s state accessibly", (kind, label, role, live) => {
    render(
      <StatePanel
        description="An explanatory state message."
        kind={kind as StateKind}
        title="State title"
      />,
    );

    const panel = screen.getByRole(role);
    expect(panel.textContent).toContain(label);
    expect(panel.getAttribute("aria-live")).toBe(live);
    expect(panel.textContent).toContain("An explanatory state message.");
    expect(panel.getAttribute("aria-busy")).toBe(kind === "loading" ? "true" : null);
  });
});
