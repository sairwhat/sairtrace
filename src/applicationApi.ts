import { invoke } from "@tauri-apps/api/core";

export type Observation<T> =
  | { state: "available"; value: T }
  | { state: "unavailable"; value?: never }
  | { state: "unsupported"; value?: never }
  | { state: "unknown"; value?: never };

export type AndroidUser = {
  id: number;
  kind: "primary" | "managedProfile" | "guest" | "restricted" | "unknown";
};

export type ApplicationUsersSnapshot = {
  deviceId: number;
  sessionRevision: number;
  users: AndroidUser[];
};

export type ApplicationKind = "system" | "updatedSystem" | "thirdParty" | "unknown";
export type ApplicationEnabledState =
  | "default"
  | "enabled"
  | "disabled"
  | "disabledByUser"
  | "disabledUntilUsed"
  | "unknown";
export type LauncherVisibility = "visible" | "notVisible" | "unknown" | "unsupported";

export type InstalledApplication = {
  packageId: string;
  versionName: Observation<string>;
  versionCode: Observation<string>;
  uid: Observation<number>;
  kind: ApplicationKind;
  enabledState: ApplicationEnabledState;
  installerPackage: Observation<string>;
  firstInstallTime: Observation<string>;
  lastUpdateTime: Observation<string>;
  launcherVisibility: LauncherVisibility;
};

export type ApplicationInventory = {
  deviceId: number;
  sessionRevision: number;
  user: AndroidUser;
  applications: InstalledApplication[];
  completeness: "complete" | "partial";
  issues: Array<
    | "packageDetailsUnavailable"
    | "launcherQueryUnavailable"
    | "packageManagerVisibilityMayBeLimited"
  >;
};

export async function listApplicationUsers(operationId: string): Promise<ApplicationUsersSnapshot> {
  return invoke<ApplicationUsersSnapshot>("list_application_users", { operationId });
}

export async function readApplicationInventory(
  operationId: string,
  userId: number,
): Promise<ApplicationInventory> {
  return invoke<ApplicationInventory>("read_application_inventory", { operationId, userId });
}
