//! Read-only Android permission and special-access inspection contracts.

use crate::{
    application::{AndroidUserId, Observation},
    device::{CancellationToken, DeviceError, DeviceId},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermissionRequestState {
    Requested,
    NotRequested,
    Unavailable,
    Unsupported,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermissionGrantState {
    Granted,
    Denied,
    NotApplicable,
    Unavailable,
    Unsupported,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppOpsMode {
    Allowed,
    Ignored,
    Errored,
    Default,
    Foreground,
    Ask,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermissionEvidenceSource {
    PackageManagerPackageDump,
    PackageManagerRequestedPermissions,
    PackageManagerInstallPermissions,
    PackageManagerRuntimePermissions,
    AppOpsShell,
    AccessibilitySettings,
    NotificationListenerSettings,
    AlwaysOnVpnSettings,
    DevicePolicyManager,
    DeviceIdleController,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PermissionEvidenceScope {
    Package,
    SelectedProfile,
    ApplicationUid,
    DeviceWide,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PermissionEvidence {
    pub source: PermissionEvidenceSource,
    pub scope: PermissionEvidenceScope,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplicationPermission {
    pub identifier: String,
    pub request_state: PermissionRequestState,
    pub grant_state: PermissionGrantState,
    pub evidence: Vec<PermissionEvidence>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplicationAppOp {
    /// Android's operation name as returned by the read-only AppOps shell API.
    pub identifier: String,
    pub mode: AppOpsMode,
    pub scope: PermissionEvidenceScope,
    pub evidence: PermissionEvidence,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SpecialAccessKind {
    Overlay,
    Accessibility,
    DeviceAdministrator,
    NotificationListener,
    UsageAccess,
    UnknownApplicationInstall,
    Vpn,
    BatteryOptimizationExemption,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpecialAccessState {
    Enabled,
    NotEnabled,
    Denied,
    ForegroundOnly,
    DefaultMode,
    Configured,
    NotConfigured,
    Exempt,
    NotExempt,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpecialAccessObservation {
    pub kind: SpecialAccessKind,
    /// `Available(false)` is emitted only when the source explicitly established absence.
    pub declared: Observation<bool>,
    pub state: Observation<SpecialAccessState>,
    pub app_op: Observation<AppOpsMode>,
    pub declared_components: Observation<Vec<String>>,
    pub active_components: Observation<Vec<String>>,
    pub evidence: Vec<PermissionEvidence>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermissionReportCompleteness {
    Complete,
    Partial,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermissionIssue {
    PackagePermissionDataUnavailable,
    PackagePermissionDataMalformed,
    RuntimePermissionDataUnavailable,
    AppOpsUnavailable,
    AppOpsMalformed,
    AppOpsAmbiguousRows,
    AppOpsUnsupported,
    AccessibilitySettingsUnavailable,
    AccessibilitySettingsMalformed,
    NotificationListenerSettingsUnavailable,
    NotificationListenerSettingsMalformed,
    AlwaysOnVpnSettingUnavailable,
    AlwaysOnVpnSettingMalformed,
    DevicePolicyDataUnavailable,
    DevicePolicyDataMalformed,
    BatteryOptimizationDataUnavailable,
    BatteryOptimizationDataMalformed,
    PlatformOutputUnsupported,
    ResponseFormatUnsupported,
    ProbeTimedOut,
    ResponseLimitReached,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermissionProbeOperation {
    PackagePermissionDump,
    AppOpsQuery,
    AccessibilitySetting,
    NotificationListenerSetting,
    DevicePolicyDump,
    AlwaysOnVpnSetting,
    DeviceIdleDump,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermissionProbeOutcome {
    Available,
    PartiallyParsed,
    Unavailable,
    Unsupported,
    UnsupportedFormat,
    Malformed,
    ResponseLimitExceeded,
    ResultLimitExceeded,
    TimedOut,
}

/// Safe technical details about one bounded probe. Raw ADB output is never retained here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionProbeDiagnostic {
    pub operation: PermissionProbeOperation,
    pub outcome: PermissionProbeOutcome,
    /// Exact stdout size when the child completed within its bound.
    pub response_bytes: Option<usize>,
    pub max_output_bytes: usize,
    pub malformed_rows: usize,
    pub ambiguous_rows: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermissionReportLimitation {
    AndroidTextOutputVariesByVersionAndOem,
    SpecialServiceDeclarationMayBeUnobservable,
    AppOpsMayBeSharedByUid,
    BatteryOptimizationListIsDeviceWide,
    AlwaysOnVpnConfigurationDoesNotProveActiveTunnel,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplicationPermissionReport {
    pub device_id: DeviceId,
    pub session_revision: u64,
    pub user_id: AndroidUserId,
    pub package_id: String,
    pub permissions: Observation<Vec<ApplicationPermission>>,
    pub app_ops: Observation<Vec<ApplicationAppOp>>,
    pub special_access: Vec<SpecialAccessObservation>,
    pub completeness: PermissionReportCompleteness,
    pub issues: Vec<PermissionIssue>,
    pub diagnostics: Vec<PermissionProbeDiagnostic>,
    pub limitations: Vec<PermissionReportLimitation>,
}

pub trait ApplicationPermissionService: Send + Sync {
    fn read_application_permissions(
        &self,
        user_id: AndroidUserId,
        package_id: &str,
        cancellation: &CancellationToken,
    ) -> Result<ApplicationPermissionReport, DeviceError>;
}
