import { invoke } from "@tauri-apps/api/core";
import type { DeviceDiagnostic } from "./deviceApi";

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
    | "installerMetadataUnavailable"
    | "packageManagerVisibilityMayBeLimited"
  >;
  diagnostics: DeviceDiagnostic[];
};

export type ApplicationLabelState =
  | "available"
  | "missing"
  | "blank"
  | "whitespaceOnly"
  | "unavailable"
  | "unsupported"
  | "unknown";

export type LocalizedApplicationLabel = {
  locale: string;
  state: ApplicationLabelState;
  value?: string;
};

export type ApplicationIconState =
  | "available"
  | "missing"
  | "fullyTransparent"
  | "unavailable"
  | "unsupported"
  | "unknown";

export type ApplicationApkMetadata = {
  deviceId: number;
  sessionRevision: number;
  userId: number;
  packageId: string;
  selectedLocale: string;
  labels: LocalizedApplicationLabel[];
  icon: {
    state: ApplicationIconState;
    adaptive: boolean;
    dataUrl?: string;
  };
  manifest: {
    packageId: Observation<string>;
    versionName: Observation<string>;
    versionCode: Observation<string>;
    minimumSdk: Observation<number>;
    targetSdk: Observation<number>;
    splitNames: string[];
  };
  signingCertificates: Observation<Array<{
    scheme: string;
    subject: string;
    issuer: string;
    validFrom: string;
    validUntil: string;
    sha256Fingerprint: string;
  }>>;
  warnings: Array<{
    code:
      | "iconResourceOutputLimit"
      | "iconResourceScanLimit"
      | "iconAssetLimit"
      | "iconFrameworkResourceUnavailable"
      | "iconResourceFormatUnsupported"
      | "iconAssetUnavailable";
    observed: number | null;
    limit: number | null;
  }>;
};

export type PermissionRequestState =
  | "requested"
  | "notRequested"
  | "unavailable"
  | "unsupported"
  | "unknown";
export type PermissionGrantState =
  | "granted"
  | "denied"
  | "notApplicable"
  | "unavailable"
  | "unsupported"
  | "unknown";
export type AppOpsMode =
  | "allowed"
  | "ignored"
  | "errored"
  | "default"
  | "foreground"
  | "ask"
  | "unknown";
export type PermissionEvidence = {
  source:
    | "packageManagerPackageDump"
    | "packageManagerRequestedPermissions"
    | "packageManagerInstallPermissions"
    | "packageManagerRuntimePermissions"
    | "appOpsShell"
    | "accessibilitySettings"
    | "notificationListenerSettings"
    | "alwaysOnVpnSettings"
    | "devicePolicyManager"
    | "deviceIdleController";
  scope: "package" | "selectedProfile" | "applicationUid" | "deviceWide";
};
export type ApplicationPermission = {
  identifier: string;
  requestState: PermissionRequestState;
  grantState: PermissionGrantState;
  evidence: PermissionEvidence[];
};
export type ApplicationAppOp = {
  identifier: string;
  mode: AppOpsMode;
  scope: PermissionEvidence["scope"];
  evidence: PermissionEvidence;
};
export type SpecialAccessKind =
  | "overlay"
  | "accessibility"
  | "deviceAdministrator"
  | "notificationListener"
  | "usageAccess"
  | "unknownApplicationInstall"
  | "vpn"
  | "batteryOptimizationExemption";
export type SpecialAccessState =
  | "enabled"
  | "notEnabled"
  | "denied"
  | "foregroundOnly"
  | "defaultMode"
  | "configured"
  | "notConfigured"
  | "exempt"
  | "notExempt";
export type SpecialAccessObservation = {
  kind: SpecialAccessKind;
  declared: Observation<boolean>;
  state: Observation<SpecialAccessState>;
  appOp: Observation<AppOpsMode>;
  declaredComponents: Observation<string[]>;
  activeComponents: Observation<string[]>;
  evidence: PermissionEvidence[];
};
export type PermissionProbeDiagnostic = {
  operation: string;
  outcome:
    | "available"
    | "partiallyParsed"
    | "unavailable"
    | "unsupported"
    | "unsupportedFormat"
    | "malformed"
    | "responseLimitExceeded"
    | "resultLimitExceeded"
    | "timedOut";
  responseBytes: number | null;
  maxOutputBytes: number;
  malformedRows: number;
  ambiguousRows: number;
};
export type ApplicationPermissionReport = {
  deviceId: number;
  sessionRevision: number;
  userId: number;
  packageId: string;
  permissions: Observation<ApplicationPermission[]>;
  appOps: Observation<ApplicationAppOp[]>;
  specialAccess: SpecialAccessObservation[];
  completeness: "complete" | "partial";
  issues: string[];
  diagnostics: PermissionProbeDiagnostic[];
  limitations: string[];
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

export async function readApplicationMetadata(
  operationId: string,
  userId: number,
  packageId: string,
  locale: string,
): Promise<ApplicationApkMetadata> {
  return invoke<ApplicationApkMetadata>("read_application_metadata", {
    operationId,
    userId,
    packageId,
    locale,
  });
}

export async function readApplicationPermissions(
  operationId: string,
  userId: number,
  packageId: string,
): Promise<ApplicationPermissionReport> {
  return invoke<ApplicationPermissionReport>("read_application_permissions", {
    operationId,
    userId,
    packageId,
  });
}
