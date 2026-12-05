// @vitest-environment jsdom
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThreatScanPanel } from "./ThreatScanPanel";

const mocks = vi.hoisted(() => ({
  listUsers: vi.fn(),
  runScan: vi.fn(),
  cancelOperation: vi.fn(),
  listen: vi.fn(),
}));

vi.mock("../applicationApi", () => ({ listApplicationUsers: mocks.listUsers }));
vi.mock("../detectionApi", () => ({
  runThreatScan: mocks.runScan,
  listenForThreatScanProgress: mocks.listen,
}));
vi.mock("../deviceApi", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../deviceApi")>()),
  isDesktopShell: () => true,
  cancelDeviceOperation: mocks.cancelOperation,
}));

afterEach(cleanup);

beforeEach(() => {
  vi.clearAllMocks();
  mocks.cancelOperation.mockResolvedValue(true);
  mocks.listen.mockResolvedValue(() => undefined);
});

describe("ThreatScanPanel session binding", () => {
  it("cancels an active scan and discards its result after the device session changes", async () => {
    mocks.listUsers
      .mockResolvedValueOnce({
        deviceId: 7,
        sessionRevision: 2,
        users: [{ id: 0, kind: "primary" }],
      })
      .mockResolvedValueOnce({
        deviceId: 7,
        sessionRevision: 3,
        users: [{ id: 0, kind: "primary" }],
      });
    let resolveScan: ((value: unknown) => void) | undefined;
    mocks.runScan.mockReturnValue(new Promise((resolve) => { resolveScan = resolve; }));

    const user = userEvent.setup();
    const { rerender } = render(
      <ThreatScanPanel deviceId={7} sessionRevision={2} mode="simple" />,
    );
    await screen.findByRole("button", { name: "Start Smart Scan" });
    await user.click(screen.getByRole("button", { name: "Start Smart Scan" }));
    await waitFor(() => expect(mocks.runScan).toHaveBeenCalledOnce());
    const operationId = mocks.runScan.mock.calls[0][0] as string;

    rerender(<ThreatScanPanel deviceId={7} sessionRevision={3} mode="simple" />);
    await waitFor(() => expect(mocks.cancelOperation).toHaveBeenCalledWith(operationId));
    resolveScan?.({
      deviceId: 7,
      sessionRevision: 2,
      userId: 0,
      strategy: "smart",
      completion: "complete",
      coverage: {
        inventoryComplete: true,
        totalApplications: 1,
        permissionInspected: 1,
        metadataInspected: 0,
        partialApplications: 0,
        failedSections: 0,
        skippedSections: 1,
        uninspectedApplications: 0,
        apkTransferBytes: 0,
        peakStagingBytes: 0,
        maxConcurrentOperations: 1,
        elapsedMilliseconds: 1,
        budget: {
          maxPermissionInspections: 12,
          maxMetadataInspections: 4,
          maxApkTransferBytes: 268435456,
          maxStagingBytes: 268435456,
          maxDurationMilliseconds: 360000,
          maxConcurrentOperations: 1,
        },
      },
      applications: [],
      findings: [],
      generatedAtUnixMs: 0,
    });

    await waitFor(() => expect(screen.queryByRole("heading", { name: "1 applications in inventory" })).toBeNull());
    expect(screen.queryByText("Inspected and uninspected packages")).toBeNull();
  });
});
