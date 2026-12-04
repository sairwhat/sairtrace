// @vitest-environment jsdom
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { listApplicationUsers, readApplicationInventory, readApplicationMetadata, cancelDeviceOperation } = vi.hoisted(() => ({
  listApplicationUsers: vi.fn(),
  readApplicationInventory: vi.fn(),
  readApplicationMetadata: vi.fn(),
  cancelDeviceOperation: vi.fn(),
}));

vi.mock("../applicationApi", () => ({
  listApplicationUsers,
  readApplicationInventory,
  readApplicationMetadata,
}));

vi.mock("../deviceApi", () => ({
  DeviceApiError: class DeviceApiError extends Error {
    constructor(readonly code: string, message: string) { super(message); }
  },
  cancelDeviceOperation,
  toDeviceApiError: (error: unknown) => error instanceof Error ? error : new Error("Request failed"),
}));

import { ApplicationInventoryPanel } from "./ApplicationInventoryPanel";

afterEach(cleanup);
beforeEach(() => {
  vi.clearAllMocks();
  listApplicationUsers.mockResolvedValue({
    deviceId: 9,
    sessionRevision: 4,
    users: [{ id: 0, kind: "primary" }],
  });
  cancelDeviceOperation.mockResolvedValue(true);
  readApplicationMetadata.mockReset();
});

describe("application inventory", () => {
  it("does not request package information without a selected session", () => {
    render(<ApplicationInventoryPanel deviceId={null} sessionRevision={null} />);

    expect(screen.getByRole("heading", { name: "Select an authorized device to inspect its applications" })).toBeTruthy();
    expect(listApplicationUsers).not.toHaveBeenCalled();
    expect(readApplicationInventory).not.toHaveBeenCalled();
  });

  it("filters packages and displays explicit unknown and no-launcher evidence", async () => {
    const user = userEvent.setup();
    readApplicationInventory.mockResolvedValue({
      deviceId: 9,
      sessionRevision: 4,
      user: { id: 0, kind: "primary" },
      completeness: "complete",
      issues: ["packageManagerVisibilityMayBeLimited"],
      applications: [
        {
          packageId: "com.example.hidden",
          versionName: { state: "unknown" },
          versionCode: { state: "available", value: "1" },
          uid: { state: "available", value: 10123 },
          kind: "thirdParty",
          enabledState: "enabled",
          installerPackage: { state: "unavailable" },
          firstInstallTime: { state: "unknown" },
          lastUpdateTime: { state: "unknown" },
          launcherVisibility: "notVisible",
        },
        {
          packageId: "com.example.launcher",
          versionName: { state: "available", value: "1.0" },
          versionCode: { state: "available", value: "2" },
          uid: { state: "available", value: 10124 },
          kind: "system",
          enabledState: "default",
          installerPackage: { state: "unavailable" },
          firstInstallTime: { state: "unavailable" },
          lastUpdateTime: { state: "unavailable" },
          launcherVisibility: "visible",
        },
      ],
    });
    render(<ApplicationInventoryPanel deviceId={9} sessionRevision={4} />);

    await user.selectOptions(await screen.findByLabelText("Android profile"), "0");
    await user.click(screen.getByRole("button", { name: "Load inventory" }));
    expect(await screen.findByText("com.example.hidden")).toBeTruthy();
    expect(screen.getByText("com.example.launcher")).toBeTruthy();
    expect(screen.getByRole("note").textContent).toContain("profile visibility rules can limit results");

    await user.click(screen.getByRole("button", { name: /com.example.hidden/ }));
    expect(screen.getAllByText("Unknown").length).toBeGreaterThan(0);
    expect(screen.getByText("No launcher activity was returned for this profile. This alone is not a risk finding.")).toBeTruthy();

    await user.selectOptions(screen.getByLabelText("Launcher activity"), "notVisible");
    expect(screen.queryByText("com.example.launcher")).toBeNull();
    expect(screen.getByText("1 applications shown from 2 packages in profile 0.")).toBeTruthy();
  });

  it("ignores an inventory response after the device session changes", async () => {
    let resolveInventory: ((value: unknown) => void) | undefined;
    readApplicationInventory.mockReturnValue(new Promise((resolve) => { resolveInventory = resolve; }));
    const user = userEvent.setup();
    const view = render(<ApplicationInventoryPanel deviceId={9} sessionRevision={4} />);
    await user.selectOptions(await screen.findByLabelText("Android profile"), "0");
    await user.click(screen.getByRole("button", { name: "Load inventory" }));

    view.rerender(<ApplicationInventoryPanel deviceId={9} sessionRevision={5} />);
    await waitFor(() => expect(listApplicationUsers).toHaveBeenCalledTimes(2));
    await act(async () => {
      resolveInventory?.({
        deviceId: 9,
        sessionRevision: 4,
        user: { id: 0, kind: "primary" },
        completeness: "complete",
        issues: [],
        applications: [{ packageId: "com.example.stale" }],
      });
    });

    expect(screen.queryByText("com.example.stale")).toBeNull();
  });

  it("cancels a running inventory operation through the typed operation API", async () => {
    let resolveInventory: ((value: unknown) => void) | undefined;
    readApplicationInventory.mockReturnValue(new Promise((resolve) => { resolveInventory = resolve; }));
    const user = userEvent.setup();
    render(<ApplicationInventoryPanel deviceId={9} sessionRevision={4} />);
    await user.selectOptions(await screen.findByLabelText("Android profile"), "0");
    await user.click(screen.getByRole("button", { name: "Load inventory" }));
    await user.click(screen.getByRole("button", { name: "Cancel request" }));

    expect(cancelDeviceOperation).toHaveBeenCalledWith(expect.stringMatching(/^inventory-/));
    await act(async () => {
      resolveInventory?.({ deviceId: 9, sessionRevision: 4, user: { id: 0, kind: "primary" }, completeness: "complete", issues: [], applications: [] });
    });
  });

  it("renders a large inventory in bounded pages", async () => {
    const user = userEvent.setup();
    readApplicationInventory.mockResolvedValue({
      deviceId: 9,
      sessionRevision: 4,
      user: { id: 0, kind: "primary" },
      completeness: "complete",
      issues: [],
      applications: Array.from({ length: 205 }, (_, index) => ({
        packageId: `com.example.package${String(index).padStart(3, "0")}`,
        versionName: { state: "unknown" },
        versionCode: { state: "unknown" },
        uid: { state: "unknown" },
        kind: "unknown",
        enabledState: "unknown",
        installerPackage: { state: "unknown" },
        firstInstallTime: { state: "unknown" },
        lastUpdateTime: { state: "unknown" },
        launcherVisibility: "unknown",
      })),
    });
    render(<ApplicationInventoryPanel deviceId={9} sessionRevision={4} />);
    await user.selectOptions(await screen.findByLabelText("Android profile"), "0");
    await user.click(screen.getByRole("button", { name: "Load inventory" }));

    const list = await screen.findByRole("list", { name: "Installed applications" });
    expect(list.querySelectorAll("li")).toHaveLength(100);
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(list.querySelectorAll("li")).toHaveLength(100);
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(list.querySelectorAll("li")).toHaveLength(5);
    expect(screen.getByText("Page 3 of 3")).toBeTruthy();
  });

  it("loads localized APK labels, raster icons, manifest details, and descriptive signer data", async () => {
    const user = userEvent.setup();
    readApplicationInventory.mockResolvedValue({
      deviceId: 9,
      sessionRevision: 4,
      user: { id: 0, kind: "primary" },
      completeness: "complete",
      issues: [],
      applications: [{
        packageId: "com.example.localized",
        versionName: { state: "available", value: "1.0" },
        versionCode: { state: "available", value: "7" },
        uid: { state: "available", value: 10101 },
        kind: "thirdParty",
        enabledState: "enabled",
        installerPackage: { state: "unavailable" },
        firstInstallTime: { state: "unavailable" },
        lastUpdateTime: { state: "available", value: "2025-01-01" },
        launcherVisibility: "visible",
      }],
    });
    readApplicationMetadata.mockResolvedValue({
      deviceId: 9,
      sessionRevision: 4,
      userId: 0,
      packageId: "com.example.localized",
      selectedLocale: "en-US",
      labels: [
        { locale: "en-US", state: "available", value: "Example <script>label</script>" },
        { locale: "fr", state: "whitespaceOnly", value: "   " },
      ],
      icon: { state: "available", adaptive: true, dataUrl: "data:image/png;base64,aGVsbG8=" },
      manifest: {
        packageId: { state: "available", value: "com.example.localized" },
        versionName: { state: "available", value: "1.0" },
        versionCode: { state: "available", value: "7" },
        minimumSdk: { state: "available", value: 23 },
        targetSdk: { state: "available", value: 35 },
        splitNames: ["config.en"],
      },
      signingCertificates: {
        state: "available",
        value: [{
          scheme: "v2",
          subject: "CN=Example",
          issuer: "CN=Example",
          validFrom: "2025-01-01",
          validUntil: "2035-01-01",
          sha256Fingerprint: "AA:BB",
        }],
      },
    });
    render(<ApplicationInventoryPanel deviceId={9} sessionRevision={4} />);
    await user.selectOptions(await screen.findByLabelText("Android profile"), "0");
    await user.click(screen.getByRole("button", { name: "Load inventory" }));
    await user.click(await screen.findByRole("button", { name: /com.example.localized/ }));
    await user.click(screen.getByRole("button", { name: "Read APK metadata" }));

    expect(await screen.findByRole("heading", { name: "Example <script>label</script>" })).toBeTruthy();
    expect(document.querySelector("script")).toBeNull();
    expect(screen.getByText(/Fully|Available/)).toBeTruthy();
    expect(screen.getByText(/Whitespace only/)).toBeTruthy();
    expect(screen.getByText(/Minimum SDK/)).toBeTruthy();
    expect(screen.getByText(/AA:BB/)).toBeTruthy();
    expect(screen.getByText(/do not establish signature validity or trust/)).toBeTruthy();
    const search = screen.getByRole("searchbox", { name: "Search package ID or loaded app name" });
    await user.type(search, "Example");
    expect(screen.getByRole("button", { name: /Example/ })).toBeTruthy();
    expect(readApplicationMetadata).toHaveBeenCalledWith(
      expect.stringMatching(/^inventory-/),
      0,
      "com.example.localized",
      expect.any(String),
    );
  });

  it("discards metadata when the selected device session changes", async () => {
    let resolveMetadata: ((value: unknown) => void) | undefined;
    const user = userEvent.setup();
    readApplicationInventory.mockResolvedValue({
      deviceId: 9,
      sessionRevision: 4,
      user: { id: 0, kind: "primary" },
      completeness: "complete",
      issues: [],
      applications: [{
        packageId: "com.example.stale",
        versionName: { state: "unknown" },
        versionCode: { state: "available", value: "1" },
        uid: { state: "unknown" },
        kind: "thirdParty",
        enabledState: "enabled",
        installerPackage: { state: "unknown" },
        firstInstallTime: { state: "unknown" },
        lastUpdateTime: { state: "unknown" },
        launcherVisibility: "visible",
      }],
    });
    readApplicationMetadata.mockReturnValue(new Promise((resolve) => { resolveMetadata = resolve; }));
    const view = render(<ApplicationInventoryPanel deviceId={9} sessionRevision={4} />);
    await user.selectOptions(await screen.findByLabelText("Android profile"), "0");
    await user.click(screen.getByRole("button", { name: "Load inventory" }));
    await user.click(await screen.findByRole("button", { name: /com.example.stale/ }));
    await user.click(screen.getByRole("button", { name: "Read APK metadata" }));

    view.rerender(<ApplicationInventoryPanel deviceId={9} sessionRevision={5} />);
    await waitFor(() => expect(cancelDeviceOperation).toHaveBeenCalled());
    await act(async () => {
      resolveMetadata?.({
        deviceId: 9,
        sessionRevision: 4,
        userId: 0,
        packageId: "com.example.stale",
        selectedLocale: "en",
        labels: [{ locale: "en", state: "available", value: "Stale name" }],
        icon: { state: "missing", adaptive: false },
        manifest: { packageId: { state: "unknown" }, versionName: { state: "unknown" }, versionCode: { state: "unknown" }, minimumSdk: { state: "unknown" }, targetSdk: { state: "unknown" }, splitNames: [] },
        signingCertificates: { state: "unknown" },
      });
    });
    expect(screen.queryByRole("heading", { name: "Stale name" })).toBeNull();
  });
});
