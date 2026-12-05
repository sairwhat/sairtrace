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

export type DeviceErrorDiagnostic = {
  operation: string;
  outputStream: "stdout" | "stderr";
  observedBytes: number;
  limitBytes: number;
};

export class DeviceApiError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly diagnostic?: DeviceErrorDiagnostic,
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

export function toDeviceApiError(error: unknown): DeviceApiError {
  if (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    "message" in error &&
    typeof error.code === "string" &&
    typeof error.message === "string"
  ) {
    const diagnostic = "diagnostic" in error && isDeviceErrorDiagnostic(error.diagnostic)
      ? error.diagnostic
      : undefined;
    return new DeviceApiError(error.code, error.message, diagnostic);
  }
  return new DeviceApiError(
    "internal",
    "The device request could not be completed. Refresh the connection and try again.",
  );
}

function isDeviceErrorDiagnostic(value: unknown): value is DeviceErrorDiagnostic {
  if (typeof value !== "object" || value === null) return false;
  const diagnostic = value as Record<string, unknown>;
  const operations = new Set([
    "listUsers",
    "listPackages",
    "dumpPackages",
    "queryLaunchers",
    "resolveApkPaths",
    "readApk",
    "dumpApplicationPermissions",
    "readApplicationAppOps",
    "readSecureSetting",
    "dumpDevicePolicy",
    "dumpDeviceIdle",
  ]);
  return typeof diagnostic.operation === "string" &&
    operations.has(diagnostic.operation) &&
    (diagnostic.outputStream === "stdout" || diagnostic.outputStream === "stderr") &&
    Number.isSafeInteger(diagnostic.observedBytes) &&
    Number.isSafeInteger(diagnostic.limitBytes) &&
    (diagnostic.observedBytes as number) >= 0 &&
    (diagnostic.observedBytes as number) <= 257 * 1024 * 1024 &&
    (diagnostic.limitBytes as number) > 0 &&
    (diagnostic.limitBytes as number) <= 256 * 1024 * 1024;
}
