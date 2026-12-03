// @vitest-environment jsdom
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const api = vi.hoisted(() => ({
  isDesktopShell: vi.fn(() => true),
  refreshDevices: vi.fn(),
  cancelDeviceOperation: vi.fn(),
  selectDevice: vi.fn(),
  clearDeviceSelection: vi.fn(),
  readSelectedDeviceMetadata: vi.fn(),
}));

vi.mock("../deviceApi", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../deviceApi")>();
  return { ...actual, ...api };
});

import { DevicePanel } from "./DevicePanel";

const snapshot = {
  revision: 9,
  tool: { version: "35.0.2", source: "androidSdkRoot" },
  devices: [
    { id: 101, state: "ready", transport: "usb", sessionIdentityAvailable: true, identityHint: "…A101", modelHint: "Pixel fixture", productHint: null },
    { id: 202, state: "unauthorized", transport: "usb", sessionIdentityAvailable: true, identityHint: "…B202", modelHint: null, productHint: null },
    { id: 303, state: "ready", transport: "networkUnsupported", sessionIdentityAvailable: true, identityHint: "…C303", modelHint: "Network fixture", productHint: null },
  ],
  selected: null,
} as const;

afterEach(cleanup);

beforeEach(() => {
  vi.clearAllMocks();
  api.isDesktopShell.mockReturnValue(true);
  api.refreshDevices.mockResolvedValue(snapshot);
  api.cancelDeviceOperation.mockResolvedValue(true);
  api.selectDevice.mockResolvedValue({ deviceId: 101, revision: 9 });
  api.clearDeviceSelection.mockResolvedValue(undefined);
  api.readSelectedDeviceMetadata.mockResolvedValue({
    manufacturer: { state: "available", value: "Example", reason: null },
    model: { state: "available", value: "Model A", reason: null },
    androidRelease: { state: "available", value: "15", reason: null },
    apiLevel: { state: "available", value: "35", reason: null },
  });
});

describe("Phase 2 device panel", () => {
  it("shows actual reported states and requires explicit authorization and target selection", async () => {
    const user = userEvent.setup();
    render(<DevicePanel />);

    expect(await screen.findByText("Authorization needed")).toBeTruthy();
    expect(screen.getByText("Wireless and network ADB are not supported in this phase. Connect by USB or use a local emulator.")).toBeTruthy();
    expect(screen.getByText(/ID …A101/)).toBeTruthy();
    expect(screen.queryByText(/serial/i)).toBeNull();

    const readySelect = screen.getAllByRole("button", { name: "Select" })[0];
    expect(readySelect.hasAttribute("disabled")).toBe(true);
    await user.click(screen.getByRole("checkbox", { name: /I own or am authorized/ }));
    await user.click(readySelect);

    await waitFor(() => expect(api.selectDevice).toHaveBeenCalledWith(101, 9, true));
    expect(await screen.findByRole("button", { name: "Read metadata" })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Read metadata" }));

    expect(await screen.findByText("Android API level")).toBeTruthy();
    expect(screen.getByText("Model A")).toBeTruthy();
    expect(api.readSelectedDeviceMetadata).toHaveBeenCalledWith(expect.stringMatching(/^op-[0-9]+-[0-9]+$/));
  });

  it("clears the selected session when operator authorization is unchecked", async () => {
    const user = userEvent.setup();
    render(<DevicePanel />);

    const authorization = await screen.findByRole("checkbox", { name: /I own or am authorized/ });
    await user.click(authorization);
    await user.click(screen.getAllByRole("button", { name: "Select" })[0]);
    await screen.findByRole("button", { name: "Read metadata" });
    await user.click(authorization);

    await waitFor(() => expect(api.clearDeviceSelection).toHaveBeenCalledOnce());
    expect(screen.queryByRole("button", { name: "Read metadata" })).toBeNull();
  });

  it("provides official-tool setup steps when ADB is missing", async () => {
    api.refreshDevices.mockRejectedValueOnce({
      code: "adbNotFound",
      message: "Android SDK Platform-Tools was not found. Follow the setup instructions, then refresh.",
    });
    render(<DevicePanel />);

    expect(await screen.findByText("Set up Android SDK Platform-Tools")).toBeTruthy();
    expect(screen.getByText(/does not download or bundle ADB/)).toBeTruthy();
  });

  it("offers cancellation for an active ADB request", async () => {
    const user = userEvent.setup();
    api.refreshDevices.mockReturnValueOnce(new Promise(() => undefined));
    render(<DevicePanel />);

    await user.click(await screen.findByRole("button", { name: "Cancel request" }));
    await waitFor(() => expect(api.cancelDeviceOperation).toHaveBeenCalledWith(expect.stringMatching(/^op-/)));
  });

});
