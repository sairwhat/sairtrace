import { invoke, isTauri } from "@tauri-apps/api/core";

export type DeviceState = "ready" | "unauthorized" | "offline" | "unsupported";
export type DeviceTransport = "usb" | "emulator" | "networkUnsupported" | "unknown";

export type DeviceSummary = {
  id: number;
  state: DeviceState;
  transport: DeviceTransport;
  sessionIdentityAvailable: boolean;
  identityHint: string;
  modelHint: string | null;
  productHint: string | null;
};

export type DeviceSnapshot = {
  revision: number;
  tool: { version: string; source: string };
  devices: DeviceSummary[];
  selected: number | null;
};

export type MetadataField =
  | { state: "available"; value: string; reason: null }
  | { state: "unavailable"; value: null; reason: "empty" | "invalid" };

export type DeviceMetadata = {
  manufacturer: MetadataField;
  model: MetadataField;
  androidRelease: MetadataField;
  apiLevel: MetadataField;
};

export type SelectedDevice = { deviceId: number; revision: number };

export type DeviceOperation =
  | "deviceDiscovery"
  | "deviceMetadata"
  | "profileListing"
  | "inventoryRead"
  | "permissionInspection"
  | "apkMetadataExtraction"
  | "threatScan"
  | "deviceRequest"
  | "listUsers"
  | "listPackages"
  | "listPackagesWithInstallerMetadata"
  | "dumpPackages"
  | "queryLaunchers"
  | "resolveApkPaths"
  | "estimateApkSize"
  | "readApk"
  | "dumpApplicationPermissions"
  | "readApplicationAppOps"
  | "readSecureSetting"
  | "dumpDevicePolicy"
  | "dumpDeviceIdle";

export type DeviceOperationStage =
  | "deviceDiscovery"
  | "deviceMetadata"
  | "profileListing"
  | "inventoryRead"
  | "permissionInspection"
  | "apkMetadataExtraction"
  | "scanPreflight"
  | "scanInventory"
  | "scanPermissionInspection"
  | "scanMetadataInspection"
  | "scanSessionValidation";

export type RetryAdvice =
  | "afterSetup"
  | "afterReconnect"
  | "afterRefresh"
  | "afterDeviceReady"
  | "afterSelection"
  | "whenIdle"
  | "afterToolUpdate"
  | "notRecommended"
  | "unknown";

export type DeviceDiagnostic = {
  code: string;
  operation: DeviceOperation;
  stage: DeviceOperationStage;
  retryAdvice: RetryAdvice;
  partialResultsAvailable: boolean;
  outputStream?: "stdout" | "stderr";
  observedBytes?: number;
  limitBytes?: number;
  exitCode?: number;
  technicalDetail?: "unsupportedDeviceCommand" | "packageManagerException" | "remoteCommandUnavailable" | "nonZeroCommandExit";
};

export type DeviceErrorContext = Pick<DeviceDiagnostic, "operation" | "stage"> & {
  partialResultsAvailable?: boolean;
};

export class DeviceApiError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly diagnostic?: DeviceDiagnostic,
  ) {
    super(message);
    this.name = "DeviceApiError";
  }
}

export function isDesktopShell(): boolean {
  return isTauri();
}

export async function refreshDevices(operationId: string): Promise<DeviceSnapshot> {
  return invoke<DeviceSnapshot>("refresh_devices", { operationId });
}

export async function cancelDeviceOperation(operationId: string): Promise<boolean> {
  return invoke<boolean>("cancel_device_operation", { operationId });
}

export async function selectDevice(
  deviceId: number,
  revision: number,
  operatorAuthorized: boolean,
): Promise<SelectedDevice> {
  return invoke<SelectedDevice>("select_device", {
    deviceId,
    revision,
    operatorAuthorized,
  });
}

export async function clearDeviceSelection(): Promise<void> {
  await invoke<void>("clear_device_selection");
}

export async function readSelectedDeviceMetadata(
  operationId: string,
): Promise<DeviceMetadata> {
  return invoke<DeviceMetadata>("read_selected_device_metadata", { operationId });
}

export function toDeviceApiError(error: unknown, context?: DeviceErrorContext): DeviceApiError {
  const payload = structuredErrorPayload(error);
  if (payload) {
    const code = knownCodes.has(payload.code as string) ? payload.code as string : "internal";
    const diagnostic = payload.diagnostic && isDeviceDiagnostic(payload.diagnostic) && payload.diagnostic.code === code
      ? payload.diagnostic
      : context ? fallbackDiagnostic(code, context) : undefined;
    return new DeviceApiError(code, safeMessage(code), diagnostic);
  }
  if (isCapabilityRejection(error)) {
    const code = "ipcPermissionDenied";
    return new DeviceApiError(code, safeMessage(code), context ? fallbackDiagnostic(code, context) : undefined);
  }
  return new DeviceApiError("internal", safeMessage("internal"), context ? fallbackDiagnostic("internal", context) : undefined);
}

function structuredErrorPayload(error: unknown): Record<string, unknown> | null {
  if (typeof error === "object" && error !== null && "code" in error && typeof error.code === "string") {
    return error as Record<string, unknown>;
  }
  const candidate = typeof error === "string"
    ? error
    : error instanceof Error
      ? error.message
      : typeof error === "object" && error !== null && "message" in error && typeof error.message === "string"
        ? error.message
        : null;
  // Tauri may reject an invoke with a serialized command error. Parse only a
  // small bounded string and then validate every field before displaying it.
  if (!candidate || candidate.length > 8192) return null;
  try {
    const parsed: unknown = JSON.parse(candidate);
    return typeof parsed === "object" && parsed !== null && !Array.isArray(parsed) &&
      "code" in parsed && typeof parsed.code === "string"
      ? parsed as Record<string, unknown>
      : null;
  } catch {
    return null;
  }
}

const knownCodes = new Set([
  "adbNotFound", "invalidAdbExecutable", "adbCommandFailed", "timedOut", "cancelled",
  "outputLimitExceeded", "unsupportedCommand", "malformedResponse", "unsupportedResponseFormat", "tooManyDevices",
  "tooManyUsers", "noSuchDevice", "deviceNotReady", "unsupportedTransport",
  "sessionIdentityUnavailable", "selectionRequired", "selectionExpired", "authorizationRequired",
  "userNotAvailable", "inventoryLimitExceeded", "apkToolsNotFound", "invalidPackageId",
  "applicationNotInInventory", "applicationInventoryStale", "apkNotAccessible", "apkMalformed",
  "apkLimitExceeded", "buildToolFailed", "busy", "invalidOperationId", "invalidScanStrategy",
  "internal", "ipcPermissionDenied",
]);

function isDeviceDiagnostic(value: unknown): value is DeviceDiagnostic {
  if (typeof value !== "object" || value === null) return false;
  const diagnostic = value as Record<string, unknown>;
  const operations = new Set<DeviceOperation>([
    "deviceDiscovery", "deviceMetadata", "profileListing", "inventoryRead",
    "permissionInspection", "apkMetadataExtraction", "threatScan", "deviceRequest",
    "listUsers", "listPackages", "listPackagesWithInstallerMetadata", "dumpPackages", "queryLaunchers", "resolveApkPaths", "estimateApkSize",
    "readApk", "dumpApplicationPermissions", "readApplicationAppOps", "readSecureSetting",
    "dumpDevicePolicy", "dumpDeviceIdle",
  ]);
  const stages = new Set<DeviceOperationStage>([
    "deviceDiscovery", "deviceMetadata", "profileListing", "inventoryRead", "permissionInspection",
    "apkMetadataExtraction", "scanPreflight", "scanInventory", "scanPermissionInspection",
    "scanMetadataInspection", "scanSessionValidation",
  ]);
  const retry = new Set<RetryAdvice>([
    "afterSetup", "afterReconnect", "afterRefresh", "afterDeviceReady", "afterSelection",
    "whenIdle", "afterToolUpdate", "notRecommended", "unknown",
  ]);
  const operation = typeof diagnostic.operation === "string" && operations.has(diagnostic.operation as DeviceOperation)
    ? diagnostic.operation
    : null;
  const outputPresent = diagnostic.outputStream === undefined && diagnostic.observedBytes === undefined && diagnostic.limitBytes === undefined;
  const outputValid = (diagnostic.outputStream === "stdout" || diagnostic.outputStream === "stderr") &&
    Number.isSafeInteger(diagnostic.observedBytes) &&
    Number.isSafeInteger(diagnostic.limitBytes) &&
    (diagnostic.observedBytes as number) >= 0 &&
    (diagnostic.observedBytes as number) <= (diagnostic.operation === "estimateApkSize" ? 1024 : 257) * 1024 * 1024 &&
    (diagnostic.limitBytes as number) > 0 &&
    (diagnostic.limitBytes as number) <= 256 * 1024 * 1024;
  const exitCodeValid = diagnostic.exitCode === undefined ||
    (Number.isSafeInteger(diagnostic.exitCode) && (diagnostic.exitCode as number) >= -255 && (diagnostic.exitCode as number) <= 255);
  const technicalDetails = new Set([
    "unsupportedDeviceCommand", "packageManagerException", "remoteCommandUnavailable", "nonZeroCommandExit",
  ]);
  const technicalDetailValid = diagnostic.technicalDetail === undefined ||
    (typeof diagnostic.technicalDetail === "string" && technicalDetails.has(diagnostic.technicalDetail));
  return typeof diagnostic.code === "string" && knownCodes.has(diagnostic.code) &&
    operation !== null && typeof diagnostic.stage === "string" && stages.has(diagnostic.stage as DeviceOperationStage) &&
    typeof diagnostic.retryAdvice === "string" && retry.has(diagnostic.retryAdvice as RetryAdvice) &&
    typeof diagnostic.partialResultsAvailable === "boolean" && (outputPresent || outputValid) &&
    exitCodeValid && technicalDetailValid;
}

function fallbackDiagnostic(code: string, context: DeviceErrorContext): DeviceDiagnostic {
  return {
    code,
    operation: context.operation,
    stage: context.stage,
    retryAdvice: retryAdvice(code),
    partialResultsAvailable: context.partialResultsAvailable ?? false,
  };
}

function retryAdvice(code: string): RetryAdvice {
  if (code === "adbNotFound" || code === "invalidAdbExecutable" || code === "apkToolsNotFound") return "afterSetup";
  if (code === "deviceNotReady" || code === "authorizationRequired") return "afterDeviceReady";
  if (code === "selectionExpired" || code === "noSuchDevice") return "afterSelection";
  if (code === "userNotAvailable" || code === "applicationInventoryStale") return "afterRefresh";
  if (code === "timedOut" || code === "outputLimitExceeded" || code === "malformedResponse" || code === "unsupportedResponseFormat" || code === "apkLimitExceeded" || code === "apkMalformed" || code === "buildToolFailed") return "notRecommended";
  if (code === "busy") return "whenIdle";
  if (code === "adbCommandFailed" || code === "unsupportedCommand") return "afterRefresh";
  return "unknown";
}

function safeMessage(code: string): string {
  const messages: Record<string, string> = {
    adbNotFound: "Android SDK Platform-Tools were not found. Install them using Android Studio SDK Manager, then retry.",
    invalidAdbExecutable: "The discovered ADB executable failed validation. Check the Android SDK Platform-Tools installation.",
    adbCommandFailed: "Android did not complete this read-only operation. Review its stage and diagnostic details before retrying.",
    unsupportedCommand: "This Android version does not support the requested command. Any independently retrieved information remains available.",
    timedOut: "The operation exceeded its time limit. Other completed sections remain available where shown.",
    cancelled: "The operation was cancelled. Completed sections remain available where shown.",
    outputLimitExceeded: "This response exceeded a safety limit. The affected details are unavailable; independently completed sections remain available.",
    malformedResponse: "The response format could not be interpreted. Affected details remain unknown; this does not indicate denial or absence.",
    unsupportedResponseFormat: "This platform response format is not supported. Affected information remains unavailable, not denied.",
    tooManyDevices: "Too many connected devices were reported to select safely. Disconnect devices you do not intend to inspect.",
    tooManyUsers: "The device reports more Android profiles than this version can safely inspect.",
    noSuchDevice: "The selected device is no longer available. Select a currently connected device.",
    deviceNotReady: "The selected device is not authorized and ready. Unlock it and approve the USB debugging prompt.",
    unsupportedTransport: "This connection type is not supported. Use USB or a local emulator.",
    sessionIdentityUnavailable: "ADB did not provide a stable connection identity. Update Android SDK Platform-Tools before selecting the device.",
    selectionRequired: "Select an authorized device before requesting its information.",
    selectionExpired: "The selected device connection changed. Select the device again before continuing.",
    authorizationRequired: "Confirm that you own or are authorized to inspect the selected device.",
    userNotAvailable: "The selected Android profile is no longer available. Refresh the profile list.",
    inventoryLimitExceeded: "This profile exceeds the safe inventory size. No incomplete list was presented.",
    apkToolsNotFound: "Android SDK Build-Tools with AAPT2 were not found. Install Build-Tools with Android Studio SDK Manager, then retry.",
    invalidPackageId: "This package identifier cannot be used for safe inspection. Refresh the application inventory.",
    applicationNotInInventory: "This application is no longer in the selected profile. Refresh the inventory.",
    applicationInventoryStale: "The application changed since inventory was loaded. Refresh before inspecting it.",
    apkNotAccessible: "Android did not expose this APK through the authorized read-only session.",
    apkMalformed: "APK metadata could not be read safely. No APK content was executed or installed.",
    apkLimitExceeded: "This APK set exceeded a safe size or resource budget. Other available metadata is retained.",
    buildToolFailed: "AAPT2 could not inspect this APK. Check the Android SDK Build-Tools installation.",
    busy: "Another local device operation is running. Wait for it to finish or cancel it.",
    invalidOperationId: "The operation identifier was invalid or already active.",
    invalidScanStrategy: "Choose a supported scan strategy.",
    ipcPermissionDenied: "SairTrace could not authorize this desktop operation. Restart the updated application and review the diagnostic code.",
    internal: "SairTrace could not complete this operation. Review sanitized diagnostic details.",
  };
  return messages[code] ?? messages.internal;
}

function isCapabilityRejection(error: unknown): boolean {
  const message = typeof error === "string"
    ? error
    : error instanceof Error
      ? error.message
      : typeof error === "object" && error !== null && "message" in error && typeof error.message === "string"
        ? error.message
        : "";
  return /not allowed by (?:the )?capabilities|command\s+[a-z0-9_-]+\s+not allowed\b|capability\s+(?:set\s+)?(?:is\s+)?(?:missing|denied)/i.test(message);
}
