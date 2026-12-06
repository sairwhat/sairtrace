// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import { App } from "./App";
import { isDesktopShell } from "./deviceApi";

afterEach(() => {
  cleanup();
  window.localStorage.clear();
  delete document.documentElement.dataset.theme;
  delete document.documentElement.dataset.themePreference;
  delete document.documentElement.dataset.interfaceScale;
});

describe("SairTrace workstation shell", () => {
  it("shows an honest empty device state without inventing information", () => {
    render(<App />);

    expect(screen.getByRole("heading", { level: 1, name: "Device overview" })).toBeTruthy();
    expect(screen.getByRole("link", { name: "Skip to content" }).getAttribute("href")).toBe("#main-content");
    expect(screen.getByRole("heading", { name: "Open the SairTrace desktop app to connect a device" })).toBeTruthy();
    expect(screen.getByText("No scan yet")).toBeTruthy();
    expect(screen.getByText("Not measured")).toBeTruthy();
    expect(screen.queryByText(/Device 1|ADB [0-9]|risk score|threats found/i)).toBeNull();
  });

  it("requires a selected desktop device before showing an application inventory or scan", async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(screen.getByRole("button", { name: "App inventory" }));
    expect(screen.getByRole("heading", { name: "Select an authorized device to inspect its applications" })).toBeTruthy();

    await user.click(screen.getByRole("button", { name: "Threat detection" }));
    expect(screen.getByRole("heading", { name: "Select an authorized device to scan" })).toBeTruthy();
  });

  it("persists the information mode across navigation and restarts", async () => {
    const user = userEvent.setup();
    const { unmount } = render(<App />);
    await user.click(screen.getByRole("tab", { name: "Advanced" }));
    await user.click(screen.getByRole("button", { name: "App inventory" }));
    expect(screen.getByRole("tab", { name: "Advanced" }).getAttribute("aria-selected")).toBe("true");
    expect(window.localStorage.getItem("st.mode")).toBe("advanced");

    unmount();
    render(<App />);
    expect(screen.getByRole("tab", { name: "Advanced" }).getAttribute("aria-selected")).toBe("true");
  });

  it("exposes only supported settings and applies theme and scan defaults locally", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(screen.getByRole("button", { name: "Settings" }));
    expect(screen.getByRole("heading", { level: 1, name: "Settings" })).toBeTruthy();

    await user.click(screen.getByRole("combobox", { name: "Theme" }));
    await user.click(screen.getByRole("option", { name: "Dark" }));
    await user.click(screen.getByRole("combobox", { name: "Default scan strategy" }));
    await user.click(screen.getByRole("option", { name: "Deep — bounded" }));
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(window.localStorage.getItem("st.theme")).toBe("dark");
    expect(window.localStorage.getItem("st.scanStrategy")).toBe("deep");
    expect(screen.queryByLabelText(/ADB executable path/i)).toBeNull();
  });

  it.each(["100", "110", "125", "150"] as const)("persists the %s%% interface scale and applies it to the workspace", async (scale) => {
    const user = userEvent.setup();
    const { unmount } = render(<App />);
    await user.click(screen.getByRole("button", { name: "Settings" }));
    await user.click(screen.getByRole("combobox", { name: "Interface size" }));
    await user.click(screen.getByRole("option", { name: `${scale}%` }));
    expect(window.localStorage.getItem("st.interfaceScale")).toBe(scale);
    expect(document.documentElement.dataset.interfaceScale).toBe(scale);
    expect(document.querySelector(".app-shell")?.getAttribute("data-interface-scale")).toBe(scale);

    unmount();
    render(<App />);
    expect(document.querySelector(".app-shell")?.getAttribute("data-interface-scale")).toBe(scale);
  });

  it("uses the native bridge only in the desktop shell", () => {
    expect(isDesktopShell()).toBe(false);
  });

  it("supports keyboard navigation and keeps unavailable modules explicit", async () => {
    const user = userEvent.setup();
    render(<App />);

    const overview = screen.getByRole("button", { name: "Overview" });
    const inventory = screen.getByRole("button", { name: "App inventory" });
    overview.focus();
    await user.keyboard("{Tab}");
    expect(document.activeElement).toBe(inventory);
    await user.keyboard("{Enter}");
    expect(inventory.getAttribute("aria-current")).toBe("page");
    expect(screen.getByRole("heading", { level: 1, name: "Application inventory" })).toBeTruthy();

    await user.click(screen.getByRole("button", { name: /Activity trace/ }));
    expect(screen.getByRole("heading", { name: "Activity tracing is not available yet" })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: /History/ }));
    expect(screen.getByRole("heading", { name: "No local history is stored" })).toBeTruthy();
  });
});
