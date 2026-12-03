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

export class DeviceApiError extends Error {
  constructor(
    readonly code: string,
    message: string,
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
    return new DeviceApiError(error.code, error.message);
  }
  return new DeviceApiError(
    "internal",
    "The device request could not be completed. Refresh the connection and try again.",
  );
}
