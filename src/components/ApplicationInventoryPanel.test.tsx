// @vitest-environment jsdom
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ApplicationPermissionReport } from "../applicationApi";

const { listApplicationUsers, readApplicationInventory, readApplicationMetadata, readApplicationPermissions, cancelDeviceOperation } = vi.hoisted(() => ({
  listApplicationUsers: vi.fn(),
  readApplicationInventory: vi.fn(),
  readApplicationMetadata: vi.fn(),
  readApplicationPermissions: vi.fn(),
  cancelDeviceOperation: vi.fn(),
}));

vi.mock("../applicationApi", () => ({
  listApplicationUsers,
  readApplicationInventory,
  readApplicationMetadata,
  readApplicationPermissions,
}));

vi.mock("../deviceApi", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../deviceApi")>()),
  cancelDeviceOperation,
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
  readApplicationPermissions.mockReset();
});

function singleApplicationInventory(packageId = "com.example.permissions", sessionRevision = 4) {
  return {
    deviceId: 9,
    sessionRevision,
    user: { id: 0, kind: "primary" },
    completeness: "complete" as const,
    issues: [],
    diagnostics: [],
    applications: [{
      packageId,
      versionName: { state: "available", value: "1.0" },
      versionCode: { state: "available", value: "1" },
      uid: { state: "available", value: 10123 },
      kind: "thirdParty",
      enabledState: "enabled",
      installerPackage: { state: "unavailable" },
      firstInstallTime: { state: "unavailable" },
      lastUpdateTime: { state: "unavailable" },
      launcherVisibility: "visible",
    }],
  };
}

function permissionReport(packageId = "com.example.permissions", sessionRevision = 4): ApplicationPermissionReport {
  return {
    deviceId: 9,
    sessionRevision,
    userId: 0,
    packageId,
    permissions: {
      state: "available",
      value: [
        {
          identifier: "android.permission.ACCESS_FINE_LOCATION",
          requestState: "requested",
          grantState: "granted",
          evidence: [{ source: "packageManagerRuntimePermissions", scope: "selectedProfile" }],
        },
        {
          identifier: "android.permission.BLUETOOTH_SCAN",
          requestState: "requested",
          grantState: "unknown",
          evidence: [{ source: "packageManagerRequestedPermissions", scope: "package" }],
        },
        {
          identifier: "android.permission.SYSTEM_ALERT_WINDOW",
          requestState: "notRequested",
          grantState: "notApplicable",
          evidence: [{ source: "packageManagerRequestedPermissions", scope: "package" }],
        },
      ],
    },
    appOps: {
      state: "available",
      value: [{
        identifier: "SYSTEM_ALERT_WINDOW",
        mode: "default",
        scope: "applicationUid",
        evidence: { source: "appOpsShell", scope: "applicationUid" },
      }],
    },
    specialAccess: [
      {
        kind: "overlay",
        declared: { state: "available", value: false },
        state: { state: "available", value: "defaultMode" },
        appOp: { state: "available", value: "default" },
        declaredComponents: { state: "unsupported" },
        activeComponents: { state: "unsupported" },
        evidence: [{ source: "appOpsShell", scope: "applicationUid" }],
      },
      {
        kind: "accessibility",
        declared: { state: "unknown" },
        state: { state: "unknown" },
        appOp: { state: "unsupported" },
        declaredComponents: { state: "unknown" },
        activeComponents: { state: "unknown" },
        evidence: [{ source: "accessibilitySettings", scope: "selectedProfile" }],
      },
      {
        kind: "batteryOptimizationExemption",
        declared: { state: "unsupported" },
        state: { state: "available", value: "exempt" },
        appOp: { state: "unsupported" },
        declaredComponents: { state: "unsupported" },
        activeComponents: { state: "unsupported" },
        evidence: [{ source: "deviceIdleController", scope: "deviceWide" }],
      },
    ],
    completeness: "partial",
    issues: ["platformOutputUnsupported"],
    diagnostics: [{
      operation: "appOpsQuery",
      outcome: "available",
      responseBytes: 1024,
      maxOutputBytes: 65536,
      malformedRows: 0,
      ambiguousRows: 0,
    }],
    limitations: ["batteryOptimizationListIsDeviceWide", "alwaysOnVpnConfigurationDoesNotProveActiveTunnel"],
  };
}

describe("application inventory", () => {
  it("does not request package information without a selected session", () => {
    render(<ApplicationInventoryPanel deviceId={null} sessionRevision={null} />);

    expect(screen.getByRole("heading", { name: "Select an authorized device to inspect its applications" })).toBeTruthy();
    expect(listApplicationUsers).not.toHaveBeenCalled();
    expect(readApplicationInventory).not.toHaveBeenCalled();
  });

  it("shows bounded APK failure diagnostics in Advanced Mode only", async () => {
    const user = userEvent.setup();
    readApplicationInventory.mockResolvedValue(singleApplicationInventory());
    readApplicationMetadata.mockRejectedValue({
      code: "outputLimitExceeded",
      diagnostic: {
        code: "outputLimitExceeded",
        operation: "readApk",
        stage: "apkMetadataExtraction",
        retryAdvice: "notRecommended",
        partialResultsAvailable: false,
        outputStream: "stdout",
        observedBytes: 67_108_865,
        limitBytes: 67_108_864,
      },
    });
    const view = render(<ApplicationInventoryPanel deviceId={9} sessionRevision={4} mode="advanced" />);

    await user.click(await screen.findByRole("combobox", { name: "Android profile" }));
await user.click(await screen.findByRole("option", { name: /Primary profile/ }));
    await user.click(screen.getByRole("button", { name: "Load inventory" }));
    await user.click(await screen.findByRole("button", { name: /com.example.permissions/ }));
    await user.click(screen.getByRole("button", { name: "Read APK metadata" }));

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("readApk");
    expect(alert.textContent).toContain("67,108,865 / 67,108,864 bytes");

    view.rerender(<ApplicationInventoryPanel deviceId={9} sessionRevision={4} mode="simple" />);
    expect(screen.getByRole("alert").textContent).not.toContain("readApk");
  });

  it("keeps the Huawei package list and explains unavailable installer metadata", async () => {
    const user = userEvent.setup();
    readApplicationInventory.mockResolvedValue({
      ...singleApplicationInventory("com.huawei.localBackup"),
      completeness: "partial",
      issues: ["installerMetadataUnavailable"],
      diagnostics: [{
        code: "adbCommandFailed",
        operation: "listPackagesWithInstallerMetadata",
        stage: "inventoryRead",
        retryAdvice: "afterRefresh",
        partialResultsAvailable: true,
        outputStream: "stderr",
        observedBytes: 1257,
        limitBytes: 4 * 1024 * 1024,
        exitCode: 255,
        technicalDetail: "packageManagerException",
      }],
    });
    render(<ApplicationInventoryPanel deviceId={9} sessionRevision={4} mode="advanced" />);

    await user.click(await screen.findByRole("combobox", { name: "Android profile" }));
    await user.click(await screen.findByRole("option", { name: /Primary profile/ }));
    await user.click(screen.getByRole("button", { name: "Load inventory" }));

    expect(await screen.findByRole("button", { name: /com\.huawei\.localBackup/ })).toBeTruthy();
    expect(screen.getByText(/installer information is unavailable/i)).toBeTruthy();
    await user.click(screen.getByText("Inventory technical diagnostics (1)"));
    expect(screen.getByText("packageManagerException")).toBeTruthy();
    expect(screen.getByText(/1,257 \/ 4,194,304 bytes/)).toBeTruthy();
  });

  it("keeps successful APK details when bounded icon extraction is unavailable", async () => {
    const user = userEvent.setup();
    readApplicationInventory.mockResolvedValue(singleApplicationInventory("com.android.chrome"));
    readApplicationMetadata.mockResolvedValue({
      deviceId: 9,
      sessionRevision: 4,
      userId: 0,
      packageId: "com.android.chrome",
      selectedLocale: "en-US",
      labels: [{ locale: "en-US", state: "available", value: "Chrome" }],
      icon: { state: "unavailable", adaptive: false },
      manifest: {
        packageId: { state: "available", value: "com.android.chrome" },
        versionName: { state: "available", value: "158.0.8127.107" },
        versionCode: { state: "unknown" },
        minimumSdk: { state: "unknown" },
        targetSdk: { state: "available", value: 36 },
        splitNames: ["config.en", "config.arm64_v8a"],
      },
      signingCertificates: { state: "unknown" },
      warnings: [
        { code: "iconResourceOutputLimit", observed: 8_388_609, limit: 8_388_608 },
        { code: "iconResourceFormatUnsupported", observed: null, limit: null },
        { code: "iconAssetUnavailable", observed: null, limit: null },
      ],
    });
    const view = render(<ApplicationInventoryPanel deviceId={9} sessionRevision={4} mode="advanced" />);

    await user.click(await screen.findByRole("combobox", { name: "Android profile" }));
await user.click(await screen.findByRole("option", { name: /Primary profile/ }));
    await user.click(screen.getByRole("button", { name: "Load inventory" }));
    await user.click(await screen.findByRole("button", { name: /com.android.chrome/ }));
    await user.click(screen.getByRole("button", { name: "Read APK metadata" }));

    expect(await screen.findByRole("heading", { name: "Chrome" })).toBeTruthy();
    expect(screen.getByText(/Icon extraction stopped at a safety bound/)).toBeTruthy();
    expect(screen.getByText(/could not interpret the icon resource response/)).toBeTruthy();
    expect(screen.getByText(/referenced icon asset could not be read/)).toBeTruthy();
    expect(screen.getByText("Target SDK")).toBeTruthy();
    expect(screen.getByText("36")).toBeTruthy();
    expect(screen.getByText(/iconResourceOutputLimit.*8388609.*8388608/).textContent).toContain("Technical:");

    view.rerender(<ApplicationInventoryPanel deviceId={9} sessionRevision={4} mode="simple" />);
    expect(screen.getByText(/Icon extraction stopped at a safety bound/).textContent).not.toContain("Technical:");
    expect(screen.getByText(/could not interpret the icon resource response/).textContent).not.toContain("Technical:");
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

    await user.click(await screen.findByRole("combobox", { name: "Android profile" }));
await user.click(await screen.findByRole("option", { name: /Primary profile/ }));
    await user.click(screen.getByRole("button", { name: "Load inventory" }));
    expect(await screen.findByText("com.example.hidden")).toBeTruthy();
    expect(screen.getByText("com.example.launcher")).toBeTruthy();
    expect(screen.getByRole("note").textContent).toContain("profile visibility rules can limit results");

    await user.click(screen.getByRole("button", { name: /com.example.hidden/ }));
    expect(screen.getAllByText("Unknown").length).toBeGreaterThan(0);
    expect(screen.getByText("No launcher activity was returned for this profile. This alone is not a risk finding.")).toBeTruthy();

    await user.click(screen.getByRole("combobox", { name: "Launcher activity" }));
    await user.click(await screen.findByRole("option", { name: "Not found" }));
    expect(screen.queryByText("com.example.launcher")).toBeNull();
    expect(screen.getByText("1 applications shown from 2 packages in profile 0.")).toBeTruthy();
  });

  it("selects a package targeted from a scan after the current profile inventory loads", async () => {
    const user = userEvent.setup();
    readApplicationInventory.mockResolvedValue(singleApplicationInventory("com.example.target"));
    render(<ApplicationInventoryPanel deviceId={9} sessionRevision={4} targetPackageId="com.example.target" />);

    await user.click(await screen.findByRole("combobox", { name: "Android profile" }));
    await user.click(await screen.findByRole("option", { name: /Primary profile/ }));
    await user.click(screen.getByRole("button", { name: "Load inventory" }));

    expect(screen.getByText(/Selected from scan:/)).toBeTruthy();
    expect(await screen.findByRole("button", { name: /com.example.target/ })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Read APK metadata" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Inspect permissions" })).toBeTruthy();
  });

  it("ignores an inventory response after the device session changes", async () => {
    let resolveInventory: ((value: unknown) => void) | undefined;
    readApplicationInventory.mockReturnValue(new Promise((resolve) => { resolveInventory = resolve; }));
    const user = userEvent.setup();
    const view = render(<ApplicationInventoryPanel deviceId={9} sessionRevision={4} />);
    await user.click(await screen.findByRole("combobox", { name: "Android profile" }));
await user.click(await screen.findByRole("option", { name: /Primary profile/ }));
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
    await user.click(await screen.findByRole("combobox", { name: "Android profile" }));
await user.click(await screen.findByRole("option", { name: /Primary profile/ }));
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
    await user.click(await screen.findByRole("combobox", { name: "Android profile" }));
await user.click(await screen.findByRole("option", { name: /Primary profile/ }));
    await user.click(screen.getByRole("button", { name: "Load inventory" }));

    const table = await screen.findByRole("table", { name: "Installed applications for the selected Android profile" });
    expect(table.querySelectorAll("tbody tr")).toHaveLength(100);
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(table.querySelectorAll("tbody tr")).toHaveLength(100);
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(table.querySelectorAll("tbody tr")).toHaveLength(5);
    expect(screen.getByText("Page 3 of 3")).toBeTruthy();
  });

  it("explains granted and unknown permission states in Simple Mode without exposing identifiers", async () => {
    const user = userEvent.setup();
    readApplicationInventory.mockResolvedValue(singleApplicationInventory());
    readApplicationPermissions.mockResolvedValue(permissionReport());
    render(<ApplicationInventoryPanel deviceId={9} sessionRevision={4} mode="simple" />);
    await user.click(await screen.findByRole("combobox", { name: "Android profile" }));
await user.click(await screen.findByRole("option", { name: /Primary profile/ }));
    await user.click(screen.getByRole("button", { name: "Load inventory" }));
    await user.click(await screen.findByRole("button", { name: /com.example.permissions/ }));
    await user.click(screen.getByText("Permissions and special access"));
    await user.click(screen.getByRole("button", { name: "Inspect permissions" }));

    expect(await screen.findByText("Precise location")).toBeTruthy();
    expect(screen.getByText("Granted by Android")).toBeTruthy();
    expect(screen.getByText("Additional Android permission")).toBeTruthy();
    expect(screen.getAllByText("Unknown").length).toBeGreaterThan(0);
    expect(screen.getByText("Default mode; effective access is not established")).toBeTruthy();
    expect(screen.getByText(/device scope/)).toBeTruthy();
    expect(screen.queryByText("android.permission.ACCESS_FINE_LOCATION")).toBeNull();

    await user.click(screen.getByRole("combobox", { name: "State" }));
    await user.click(await screen.findByRole("option", { name: "Denied or not enabled" }));
    expect(screen.queryByText("Precise location")).toBeNull();
    expect(screen.queryByText("Additional Android permission")).toBeNull();
  });

  it("shows permission identifiers, AppOps modes, and evidence in Advanced Mode", async () => {
    const user = userEvent.setup();
    readApplicationInventory.mockResolvedValue(singleApplicationInventory());
    readApplicationPermissions.mockResolvedValue(permissionReport());
    render(<ApplicationInventoryPanel deviceId={9} sessionRevision={4} mode="advanced" />);
    await user.click(await screen.findByRole("combobox", { name: "Android profile" }));
await user.click(await screen.findByRole("option", { name: /Primary profile/ }));
    await user.click(screen.getByRole("button", { name: "Load inventory" }));
    await user.click(await screen.findByRole("button", { name: /com.example.permissions/ }));
    await user.click(screen.getByText("Permissions and special access"));
    await user.click(screen.getByRole("button", { name: "Inspect permissions" }));

    expect(await screen.findByText("android.permission.ACCESS_FINE_LOCATION")).toBeTruthy();
    const appOps = screen.getByRole("heading", { name: "AppOps modes" }).parentElement;
    expect(appOps?.textContent).toContain("SYSTEM_ALERT_WINDOW: default");
    expect(appOps?.textContent).toContain("applicationUid; appOpsShell");
    expect(screen.getAllByText("AppOps: Not applicable").length).toBeGreaterThan(0);
    expect(screen.getByText("Capability declared: Not applicable")).toBeTruthy();
    expect(screen.getByText(/AppOps Default is not proof of allow or deny/)).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Technical diagnostics" })).toBeTruthy();
    expect(screen.getByLabelText("Technical inspection diagnostics").textContent)
      .toContain("appOpsQuery: available; 1.0 KiB of 64.0 KiB maximum");
  });

  it("explains bounded and ambiguous probe results without exposing them as denials", async () => {
    const user = userEvent.setup();
    const report = permissionReport();
    report.issues = ["responseLimitReached", "appOpsAmbiguousRows"];
    report.diagnostics = [
      {
        operation: "packagePermissionDump",
        outcome: "responseLimitExceeded",
        responseBytes: null,
        maxOutputBytes: 4194304,
        malformedRows: 0,
        ambiguousRows: 0,
      },
      {
        operation: "appOpsQuery",
        outcome: "partiallyParsed",
        responseBytes: 2048,
        maxOutputBytes: 65536,
        malformedRows: 0,
        ambiguousRows: 2,
      },
    ];
    readApplicationInventory.mockResolvedValue(singleApplicationInventory());
    readApplicationPermissions.mockResolvedValue(report);
    render(<ApplicationInventoryPanel deviceId={9} sessionRevision={4} mode="advanced" />);
    await user.click(await screen.findByRole("combobox", { name: "Android profile" }));
await user.click(await screen.findByRole("option", { name: /Primary profile/ }));
    await user.click(screen.getByRole("button", { name: "Load inventory" }));
    await user.click(await screen.findByRole("button", { name: /com.example.permissions/ }));
    await user.click(screen.getByText("Permissions and special access"));
    await user.click(screen.getByRole("button", { name: "Inspect permissions" }));

    expect(await screen.findByText(/responseLimitReached/)).toBeTruthy();
    expect(screen.getByText(/response byte limit reached; ADB transfer stopped/)).toBeTruthy();
    expect(screen.getByText(/conflicting row\(s\)/)).toBeTruthy();
  });

  it("explains unavailable and unsupported permission sections in Simple Mode", async () => {
    const user = userEvent.setup();
    const report = permissionReport();
    report.issues = ["responseLimitReached", "responseFormatUnsupported"];
    readApplicationInventory.mockResolvedValue(singleApplicationInventory());
    readApplicationPermissions.mockResolvedValue(report);
    render(<ApplicationInventoryPanel deviceId={9} sessionRevision={4} mode="simple" />);
    await user.click(await screen.findByRole("combobox", { name: "Android profile" }));
await user.click(await screen.findByRole("option", { name: /Primary profile/ }));
    await user.click(screen.getByRole("button", { name: "Load inventory" }));
    await user.click(await screen.findByRole("button", { name: /com.example.permissions/ }));
    await user.click(screen.getByText("Permissions and special access"));
    await user.click(screen.getByRole("button", { name: "Inspect permissions" }));

    const notes = screen.getByLabelText("Inspection notes").textContent ?? "";
    expect(notes).toContain("An inspection response exceeded its safety limit");
    expect(notes).toContain("Android returned a format this version does not recognize");
    expect(notes).not.toContain("responseLimitReached");
  });

  it("discards a permission report after the selected transport session changes", async () => {
    let resolveReport: ((value: unknown) => void) | undefined;
    const user = userEvent.setup();
    readApplicationInventory.mockResolvedValue(singleApplicationInventory());
    readApplicationPermissions.mockReturnValue(new Promise((resolve) => { resolveReport = resolve; }));
    const view = render(<ApplicationInventoryPanel deviceId={9} sessionRevision={4} />);
    await user.click(await screen.findByRole("combobox", { name: "Android profile" }));
await user.click(await screen.findByRole("option", { name: /Primary profile/ }));
    await user.click(screen.getByRole("button", { name: "Load inventory" }));
    await user.click(await screen.findByRole("button", { name: /com.example.permissions/ }));
    await user.click(screen.getByText("Permissions and special access"));
    await user.click(screen.getByRole("button", { name: "Inspect permissions" }));

    view.rerender(<ApplicationInventoryPanel deviceId={9} sessionRevision={5} />);
    await waitFor(() => expect(cancelDeviceOperation).toHaveBeenCalled());
    await act(async () => resolveReport?.(permissionReport("com.example.permissions", 4)));
    expect(screen.queryByText("Precise location")).toBeNull();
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
      warnings: [],
    });
    render(<ApplicationInventoryPanel deviceId={9} sessionRevision={4} mode="advanced" />);
    await user.click(await screen.findByRole("combobox", { name: "Android profile" }));
await user.click(await screen.findByRole("option", { name: /Primary profile/ }));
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
    await user.click(await screen.findByRole("combobox", { name: "Android profile" }));
await user.click(await screen.findByRole("option", { name: /Primary profile/ }));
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
        warnings: [],
      });
    });
    expect(screen.queryByRole("heading", { name: "Stale name" })).toBeNull();
  });
});
