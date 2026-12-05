// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import { App } from "./App";
import { isDesktopShell } from "./deviceApi";

afterEach(cleanup);

describe("SairTrace desktop shell", () => {
  it("explains that device access is available only in the desktop app without inventing data", () => {
    render(<App />);

    expect(screen.getByRole("heading", { level: 1, name: "See clearly. Decide safely." })).toBeTruthy();
    expect(screen.getByRole("link", { name: "Skip to content" }).getAttribute("href")).toBe("#main-content");
    expect(screen.getByRole("heading", { name: "Open the SairTrace desktop app to connect a device" })).toBeTruthy();
    expect(screen.queryByText(/Device 1|ADB [0-9]/)).toBeNull();
    expect(screen.queryByText(/apps scanned|risk score|threats found/i)).toBeNull();
  });

  it("requires a selected desktop device before showing an application inventory", async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(screen.getByRole("button", { name: "App inventory" }));
    expect(screen.getByRole("heading", { name: "Select an authorized device to inspect its applications" })).toBeTruthy();
    expect(screen.getByRole("status").textContent).toContain("Go to Overview");
  });

  it("uses the native bridge only in the desktop shell", () => {
    expect(isDesktopShell()).toBe(false);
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
    expect(screen.getByText("Operation-specific")).toBeTruthy();
  });

  it("explains explicit selection and read-only inspection", () => {
    render(<App />);

    expect(screen.getByText("Confirm authorization")).toBeTruthy();
    expect(screen.getByText("Inventory reads package metadata only; SairTrace cannot change applications.")).toBeTruthy();
  });

  it("keeps tracing and history states explicit rather than inventing activity", async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(screen.getByRole("button", { name: "Activity trace" }));
    expect(screen.getByRole("heading", { name: "Activity trace" })).toBeTruthy();
    expect(screen.getByRole("status").textContent).toContain("Activity tracing is not implemented or running.");

    await user.click(screen.getByRole("button", { name: "History" }));
    expect(screen.getByRole("status").textContent).toContain("No history has been recorded");
    expect(screen.getByRole("status").textContent).toContain("No scan or activity history is stored.");
    expect(screen.getByRole("status").textContent).toContain("Local history is not implemented.");
  });

  it("requires an explicitly selected device before showing threat scan results", async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(screen.getByRole("button", { name: "Threat detection" }));
    expect(screen.getByRole("heading", { level: 1, name: "Threat detection" })).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Select an authorized device to scan" })).toBeTruthy();
    expect(screen.queryByText(/Review suggested|Elevated concern|High concern/)).toBeNull();
  });
});
