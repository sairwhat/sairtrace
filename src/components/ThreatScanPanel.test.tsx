// @vitest-environment jsdom
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ScanStrategy, ThreatScanProgress, ThreatScanReport } from "../detectionApi";
import { ThreatScanPanel } from "./ThreatScanPanel";

const mocks = vi.hoisted(() => ({
  listUsers: vi.fn(),
  runScan: vi.fn(),
  cancelOperation: vi.fn(),
}));

vi.mock("../applicationApi", () => ({ listApplicationUsers: mocks.listUsers }));
vi.mock("../detectionApi", () => ({ runThreatScan: mocks.runScan }));
vi.mock("../deviceApi", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../deviceApi")>()),
  isDesktopShell: () => true,
  cancelDeviceOperation: mocks.cancelOperation,
}));

afterEach(cleanup);

beforeEach(() => {
  vi.clearAllMocks();
  mocks.listUsers.mockResolvedValue({ deviceId: 7, sessionRevision: 2, users: [{ id: 0, kind: "primary" }] });
  mocks.cancelOperation.mockResolvedValue(true);
});

function report(overrides: Partial<ThreatScanReport> = {}): ThreatScanReport {
  return {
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
      metadataSizeEstimates: 0,
      metadataDeferredForTransferBudget: 0,
      metadataTriageInspected: 0,
      metadataCoverageSampled: 0,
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
    ...overrides,
  };
}

describe("ThreatScanPanel", () => {
  it.each<ScanStrategy>(["quick", "smart", "deep"])("initializes the %s strategy without changing scan safety", async (strategy) => {
    render(<ThreatScanPanel deviceId={7} sessionRevision={2} mode="simple" defaultStrategy={strategy} />);
    const select = await screen.findByRole("combobox", { name: "Scan strategy" });
    expect(select.textContent?.toLocaleLowerCase()).toContain(strategy);
    expect(screen.getByRole("button", { name: `Start ${capitalize(strategy)} Scan` })).toBeTruthy();
  });

  it("sends progress through the invocation callback and displays it before completion", async () => {
    let finishScan: ((value: ThreatScanReport) => void) | undefined;
    mocks.runScan.mockImplementation(async (...args: unknown[]) => {
      const onProgress = args[5] as (progress: ThreatScanProgress) => void;
      onProgress({
        operationId: args[0] as string,
        deviceId: 7,
        sessionRevision: 2,
        userId: 0,
        strategy: "smart",
        stage: "inventory",
        completed: 0,
        total: 20,
        currentPackageId: null,
        newlyObservedFindings: [],
        apkTransferBytes: 0,
      });
      return await new Promise<ThreatScanReport>((resolve) => { finishScan = resolve; });
    });
    const user = userEvent.setup();
    render(<ThreatScanPanel deviceId={7} sessionRevision={2} mode="simple" />);
    await user.click(await screen.findByRole("button", { name: "Start Smart Scan" }));
    await waitFor(() => expect(mocks.runScan).toHaveBeenCalledOnce());
    expect(mocks.runScan.mock.calls[0]).toHaveLength(6);
    expect(await screen.findByText("Reading package inventory")).toBeTruthy();
    finishScan?.(report());
    expect(await screen.findByRole("heading", { name: "1 applications in inventory" })).toBeTruthy();
  });

  it("cancels an active scan and discards its result after the device session changes", async () => {
    let resolveScan: ((value: ThreatScanReport) => void) | undefined;
    mocks.runScan.mockReturnValue(new Promise((resolve) => { resolveScan = resolve; }));

    const user = userEvent.setup();
    const { rerender } = render(<ThreatScanPanel deviceId={7} sessionRevision={2} mode="simple" />);
    await user.click(await screen.findByRole("button", { name: "Start Smart Scan" }));
    await waitFor(() => expect(mocks.runScan).toHaveBeenCalledOnce());
    const operationId = mocks.runScan.mock.calls[0][0] as string;

    rerender(<ThreatScanPanel deviceId={7} sessionRevision={3} mode="simple" />);
    await waitFor(() => expect(mocks.cancelOperation).toHaveBeenCalledWith(operationId));
    resolveScan?.(report());

    await waitFor(() => expect(screen.queryByRole("heading", { name: "1 applications in inventory" })).toBeNull());
    expect(screen.queryByText("Inspected and uninspected packages")).toBeNull();
  });

  it("shows structured, actionable errors and technical fields in Advanced mode", async () => {
    mocks.runScan.mockRejectedValue({
      code: "outputLimitExceeded",
      diagnostic: {
        code: "outputLimitExceeded",
        operation: "readApk",
        stage: "scanMetadataInspection",
        retryAdvice: "notRecommended",
        partialResultsAvailable: true,
        outputStream: "stdout",
        observedBytes: 1025,
        limitBytes: 1024,
      },
    });
    const user = userEvent.setup();
    render(<ThreatScanPanel deviceId={7} sessionRevision={2} mode="advanced" />);
    await user.click(await screen.findByRole("button", { name: "Start Smart Scan" }));

    expect(await screen.findByText(/response exceeded a safety limit/i)).toBeTruthy();
    await user.click(screen.getByText("Technical diagnostics"));
    expect(screen.getByText("readApk", { selector: "code" })).toBeTruthy();
    expect(screen.getByText("scanMetadataInspection", { selector: "code" })).toBeTruthy();
    expect(screen.getByText("1,025 / 1,024 bytes", { selector: "code" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Copy sanitized diagnostics" })).toBeTruthy();
  });

  it("separates inventory and detail coverage and keeps budget diagnostics in Advanced mode", async () => {
    const application: ThreatScanReport["applications"][number] = {
      packageId: "org.example.fixture",
      applicationKind: "thirdParty",
      classification: "insufficientEvidence",
      metadataState: "skipped",
      permissionState: "available",
      metadataSkipReason: "perApplicationTransferBudget",
      permissionSkipReason: null,
      metadataError: "apkLimitExceeded",
      permissionError: null,
      metadataDiagnostic: null,
      permissionDiagnostic: null,
      findings: [],
      evidence: [],
      limitations: [],
    };
    const completedReport = report({
      completion: "partial",
      coverage: {
        ...report().coverage,
        totalApplications: 1,
        permissionInspected: 1,
        metadataSizeEstimates: 1,
        metadataDeferredForTransferBudget: 1,
      },
      applications: [application],
    });
    mocks.runScan.mockResolvedValue(completedReport);
    const user = userEvent.setup();
    const { rerender } = render(<ThreatScanPanel deviceId={7} sessionRevision={2} mode="simple" />);
    await user.click(await screen.findByRole("button", { name: "Start Smart Scan" }));

    expect(await screen.findByRole("progressbar", { name: "Permissions: 100 percent" })).toBeTruthy();
    expect(screen.getByRole("progressbar", { name: "APK metadata: 0 percent" })).toBeTruthy();
    expect(screen.getByText(/deferred before transfer: exceeds this scan slot/i)).toBeTruthy();
    expect(screen.queryByText("Advanced scan metrics and limits")).toBeNull();

    rerender(<ThreatScanPanel deviceId={7} sessionRevision={2} mode="advanced" />);
    expect(screen.getByText("Advanced scan metrics and limits")).toBeTruthy();
    expect(screen.getByText("Metadata candidates deferred by transfer budget")).toBeTruthy();
  });

  it("routes an uninspected result to targeted inventory inspection", async () => {
    const application: ThreatScanReport["applications"][number] = {
      packageId: "org.example.uninspected",
      applicationKind: "thirdParty",
      classification: "notInspected",
      metadataState: "skipped",
      permissionState: "skipped",
      metadataSkipReason: "strategyBudget",
      permissionSkipReason: "strategyBudget",
      metadataError: null,
      permissionError: null,
      metadataDiagnostic: null,
      permissionDiagnostic: null,
      findings: [],
      evidence: [],
      limitations: [],
    };
    const onInspectPackage = vi.fn();
    mocks.runScan.mockResolvedValue(report({ applications: [application] }));
    const user = userEvent.setup();
    render(<ThreatScanPanel deviceId={7} sessionRevision={2} mode="simple" onInspectPackage={onInspectPackage} />);
    await user.click(await screen.findByRole("button", { name: "Start Smart Scan" }));
    await user.click(await screen.findByText("org.example.uninspected", { selector: "code" }));
    await user.click(screen.getByRole("button", { name: "Inspect this package in inventory" }));

    expect(onInspectPackage).toHaveBeenCalledWith("org.example.uninspected");
  });
});

function capitalize(value: string): string {
  return `${value[0].toUpperCase()}${value.slice(1)}`;
}
