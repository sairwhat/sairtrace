// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import { App } from "./App";

afterEach(cleanup);

describe("Phase 1 desktop shell", () => {
  it("shows an honest unavailable state without sample device results", () => {
    render(<App />);

    expect(screen.getByRole("heading", { level: 1, name: "See clearly. Decide safely." })).toBeTruthy();
    expect(screen.getByRole("link", { name: "Skip to content" }).getAttribute("href")).toBe("#main-content");
    expect(screen.getByRole("status").textContent).toContain(
      "Device discovery and inspection are not implemented in this phase.",
    );
    expect(screen.queryByText(/apps scanned|risk score|threats found/i)).toBeNull();
  });

  it("supports keyboard navigation between primary views", async () => {
    const user = userEvent.setup();
    render(<App />);

    const overview = screen.getByRole("button", { name: "Overview" });
    const inventory = screen.getByRole("button", { name: "App inventory" });
    overview.focus();
    await user.keyboard("{Tab}");

    expect(document.activeElement).toBe(inventory);
    await user.keyboard("{Enter}");
    expect(inventory.getAttribute("aria-current")).toBe("page");
    expect(screen.getByRole("heading", { level: 1, name: "App inventory" })).toBeTruthy();
  });

  it("switches between Simple and Advanced content with accessible pressed state", async () => {
    const user = userEvent.setup();
    render(<App />);

    const simple = screen.getByRole("button", { name: "Simple" });
    const advanced = screen.getByRole("button", { name: "Advanced" });
    expect(simple.getAttribute("aria-pressed")).toBe("true");

    await user.click(advanced);
    expect(advanced.getAttribute("aria-pressed")).toBe("true");
    expect(simple.getAttribute("aria-pressed")).toBe("false");
    expect(screen.getByRole("heading", { name: "Implementation details" })).toBeTruthy();
    expect(screen.getByText("None granted")).toBeTruthy();
  });

  it("labels the planned workflow as unavailable product direction", () => {
    render(<App />);

    expect(screen.getByText("Planned")).toBeTruthy();
    expect(screen.getByText("These are product goals, not actions available in this preview.")).toBeTruthy();
  });

  it("keeps tracing and history states explicit rather than inventing activity", async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(screen.getByRole("button", { name: "Activity trace" }));
    expect(screen.getByRole("heading", { name: "Activity trace" })).toBeTruthy();
    expect(screen.getByRole("status").textContent).toContain("No device is monitored by this preview.");

    await user.click(screen.getByRole("button", { name: "History" }));
    expect(screen.getByRole("status").textContent).toContain("No history has been recorded");
    expect(screen.getByRole("status").textContent).toContain("Local history is not implemented.");
  });
});
