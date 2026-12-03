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
