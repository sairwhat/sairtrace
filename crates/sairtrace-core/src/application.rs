//! Read-only Android application inventory contracts.

use crate::device::{CancellationToken, DeviceError, DeviceId};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AndroidUserId(u32);

impl AndroidUserId {
    pub const fn from_raw(value: u32) -> Self {
        Self(value)
    }

    pub const fn raw(self) -> u32 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AndroidUserKind {
    Primary,
    ManagedProfile,
    Guest,
    Restricted,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AndroidUser {
    pub id: AndroidUserId,
    pub kind: AndroidUserKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplicationUsersSnapshot {
    pub device_id: DeviceId,
    pub session_revision: u64,
    pub users: Vec<AndroidUser>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Observation<T> {
    Available(T),
    Unavailable,
    Unsupported,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplicationKind {
    System,
    UpdatedSystem,
    ThirdParty,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplicationEnabledState {
    Default,
    Enabled,
    Disabled,
    DisabledByUser,
    DisabledUntilUsed,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LauncherVisibility {
    Visible,
    NotVisible,
    Unknown,
    Unsupported,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledApplication {
    pub package_id: String,
    pub version_name: Observation<String>,
    pub version_code: Observation<u64>,
    pub uid: Observation<u32>,
    pub kind: ApplicationKind,
    pub enabled_state: ApplicationEnabledState,
    pub installer_package: Observation<String>,
    /// Device-reported timestamp text; Android versions format this field differently.
    pub first_install_time: Observation<String>,
    /// Device-reported timestamp text; Android versions format this field differently.
    pub last_update_time: Observation<String>,
    pub launcher_visibility: LauncherVisibility,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InventoryIssue {
    PackageDetailsUnavailable,
    LauncherQueryUnavailable,
    InstallerMetadataUnavailable,
    PackageManagerVisibilityMayBeLimited,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InventoryCompleteness {
    Complete,
    Partial,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplicationInventory {
    pub device_id: DeviceId,
    pub session_revision: u64,
    pub user: AndroidUser,
    pub applications: Vec<InstalledApplication>,
    pub completeness: InventoryCompleteness,
    pub issues: Vec<InventoryIssue>,
    /// Sanitized command outcomes for optional inventory sections.
    pub diagnostics: Vec<DeviceError>,
}

pub trait ApplicationInventoryService: Send + Sync {
    fn list_application_users(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<ApplicationUsersSnapshot, DeviceError>;

    fn read_application_inventory(
        &self,
        user_id: AndroidUserId,
        cancellation: &CancellationToken,
    ) -> Result<ApplicationInventory, DeviceError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplicationLabelState {
    Available,
    Missing,
    Blank,
    WhitespaceOnly,
    Unavailable,
    Unsupported,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalizedApplicationLabel {
    /// Empty string represents the Android default locale.
    pub locale: String,
    pub state: ApplicationLabelState,
    /// Kept only when the AAPT2 response contains a label. Rendered as plain text.
    pub value: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplicationIconState {
    Available,
    Missing,
    FullyTransparent,
    Unavailable,
    Unsupported,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplicationIconMetadata {
    pub state: ApplicationIconState,
    pub adaptive: bool,
    /// A bounded PNG data URL generated locally from a decoded raster image.
    pub data_url: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplicationManifestMetadata {
    pub package_id: Observation<String>,
    pub version_name: Observation<String>,
    pub version_code: Observation<u64>,
    pub minimum_sdk: Observation<u32>,
    pub target_sdk: Observation<u32>,
    pub split_names: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigningCertificateMetadata {
    pub scheme: String,
    pub subject: String,
    pub issuer: String,
    pub valid_from: String,
    pub valid_until: String,
    pub sha256_fingerprint: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplicationMetadataWarningCode {
    IconResourceOutputLimit,
    IconResourceScanLimit,
    IconAssetLimit,
    IconFrameworkResourceUnavailable,
    IconResourceFormatUnsupported,
    IconAssetUnavailable,
}

/// A bounded extraction step affected this metadata section. `observed` is
/// present only when the analyzer can report a trustworthy count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplicationMetadataWarning {
    pub code: ApplicationMetadataWarningCode,
    pub observed: Option<u64>,
    pub limit: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplicationApkMetadata {
    pub device_id: DeviceId,
    pub session_revision: u64,
    pub user_id: AndroidUserId,
    pub package_id: String,
    pub selected_locale: String,
    pub labels: Vec<LocalizedApplicationLabel>,
    pub icon: ApplicationIconMetadata,
    pub manifest: ApplicationManifestMetadata,
    /// Certificate fields are descriptive. Their presence does not imply that
    /// the APK signature was cryptographically verified or trusted.
    pub signing_certificates: Observation<Vec<SigningCertificateMetadata>>,
    /// APK bytes streamed during this request; cache hits report zero.
    pub transferred_bytes: usize,
    /// Largest staged APK size during this request. Operations are sequential.
    pub peak_staging_bytes: usize,
    /// Non-fatal extraction limits. Independent metadata fields remain usable.
    pub warnings: Vec<ApplicationMetadataWarning>,
}

pub trait ApplicationMetadataService: Send + Sync {
    fn read_application_metadata(
        &self,
        user_id: AndroidUserId,
        package_id: &str,
        locale: &str,
        cancellation: &CancellationToken,
    ) -> Result<ApplicationApkMetadata, DeviceError>;
}
