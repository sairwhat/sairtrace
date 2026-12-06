use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
    deadline: Option<Instant>,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            deadline: None,
        }
    }

    /// Creates a child token that shares explicit cancellation with its parent
    /// while imposing an operation-local deadline.
    pub fn with_timeout(&self, timeout: Duration) -> Self {
        let now = Instant::now();
        let local_deadline = now.checked_add(timeout).unwrap_or(now);
        Self {
            cancelled: Arc::clone(&self.cancelled),
            deadline: Some(
                self.deadline
                    .map_or(local_deadline, |parent| parent.min(local_deadline)),
            ),
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst) || self.is_timed_out()
    }

    pub fn is_timed_out(&self) -> bool {
        !self.cancelled.load(Ordering::SeqCst)
            && self
                .deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
    }
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod cancellation_tests {
    use super::CancellationToken;
    use std::time::Duration;

    #[test]
    fn child_deadline_is_local_and_explicit_cancellation_is_shared() {
        let parent = CancellationToken::new();
        let child = parent.with_timeout(Duration::ZERO);

        assert!(child.is_cancelled());
        assert!(child.is_timed_out());
        assert!(!parent.is_cancelled());

        parent.cancel();
        assert!(child.is_cancelled());
        assert!(!child.is_timed_out());
    }

    #[test]
    fn nested_operation_deadlines_cannot_outlive_the_scan_deadline() {
        let scan = CancellationToken::new().with_timeout(Duration::ZERO);
        let adb_operation = scan.with_timeout(Duration::from_secs(60));

        assert!(adb_operation.is_timed_out());
        assert!(scan.is_timed_out());
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DeviceId(u64);

impl DeviceId {
    pub const fn from_raw(value: u64) -> Self {
        Self(value)
    }

    pub const fn raw(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceState {
    Ready,
    Unauthorized,
    Offline,
    Unsupported,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceTransport {
    Usb,
    Emulator,
    NetworkUnsupported,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceSummary {
    pub id: DeviceId,
    pub state: DeviceState,
    pub transport: DeviceTransport,
    pub session_identity_available: bool,
    pub identity_hint: String,
    pub model_hint: Option<String>,
    pub product_hint: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdbToolSource {
    AndroidSdkRoot,
    AndroidHome,
    StandardSdkLocation,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdbToolStatus {
    pub version: String,
    pub source: AdbToolSource,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceSession {
    pub device_id: DeviceId,
    pub revision: u64,
    operator_authorized: bool,
}

impl DeviceSession {
    pub fn new(device_id: DeviceId, revision: u64, operator_authorized: bool) -> Self {
        Self {
            device_id,
            revision,
            operator_authorized,
        }
    }

    pub fn operator_authorized(&self) -> bool {
        self.operator_authorized
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MetadataUnavailableReason {
    EmptyValue,
    InvalidValue,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MetadataField {
    Available(String),
    Unavailable(MetadataUnavailableReason),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceMetadata {
    pub manufacturer: MetadataField,
    pub model: MetadataField,
    pub android_release: MetadataField,
    pub api_level: MetadataField,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceErrorCode {
    AdbNotFound,
    InvalidAdbExecutable,
    AdbCommandFailed,
    TimedOut,
    Cancelled,
    OutputLimitExceeded,
    UnsupportedCommand,
    MalformedResponse,
    UnsupportedResponseFormat,
    TooManyDevices,
    TooManyUsers,
    NoSuchDevice,
    DeviceNotReady,
    UnsupportedTransport,
    SessionIdentityUnavailable,
    SelectionRequired,
    SelectionExpired,
    AuthorizationRequired,
    UserNotAvailable,
    InventoryLimitExceeded,
    ApkToolsNotFound,
    InvalidPackageId,
    ApplicationNotInInventory,
    ApplicationInventoryStale,
    ApkNotAccessible,
    ApkMalformed,
    ApkLimitExceeded,
    BuildToolFailed,
    Busy,
    InvalidOperationId,
    Internal,
}

/// A fixed, data-free operation label that is safe to expose in local diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceOperationKind {
    ListUsers,
    ListPackages,
    ListPackagesWithInstallerMetadata,
    DumpPackages,
    QueryLaunchers,
    ResolveApkPaths,
    EstimateApkSize,
    ReadApk,
    DumpApplicationPermissions,
    ReadApplicationAppOps,
    ReadSecureSetting,
    DumpDevicePolicy,
    DumpDeviceIdle,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceOutputStream {
    Stdout,
    Stderr,
}

/// Sanitized explanation categories derived from bounded command output.
/// Raw device text is never retained in `DeviceError` or returned over IPC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceDiagnosticDetail {
    UnsupportedDeviceCommand,
    PackageManagerException,
    RemoteCommandUnavailable,
    NonZeroCommandExit,
}

/// The typed part of a request pipeline where a device error surfaced.
/// These labels are safe to show in local diagnostics; they never contain device data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceOperationStage {
    DeviceDiscovery,
    DeviceMetadata,
    ProfileListing,
    InventoryRead,
    PermissionInspection,
    ApkMetadataExtraction,
    ScanPreflight,
    ScanInventory,
    ScanPermissionInspection,
    ScanMetadataInspection,
    ScanSessionValidation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceError {
    pub code: DeviceErrorCode,
    pub operation: Option<DeviceOperationKind>,
    pub stage: Option<DeviceOperationStage>,
    /// Bytes actually read; for an output-limit error this is bounded to limit + 1.
    pub observed_bytes: Option<usize>,
    pub limit_bytes: Option<usize>,
    pub output_stream: Option<DeviceOutputStream>,
    /// Exit status from a completed child process, when available.
    pub exit_code: Option<i32>,
    /// A fixed, sanitized category; never raw Android output.
    pub technical_detail: Option<DeviceDiagnosticDetail>,
    /// APK bytes streamed during a metadata request when the adapter can report them.
    pub transfer_bytes: Option<usize>,
    /// Largest short-lived staged APK size when the adapter can report it.
    pub peak_staging_bytes: Option<usize>,
}

impl DeviceError {
    pub const fn new(code: DeviceErrorCode) -> Self {
        Self {
            code,
            operation: None,
            stage: None,
            observed_bytes: None,
            limit_bytes: None,
            output_stream: None,
            exit_code: None,
            technical_detail: None,
            transfer_bytes: None,
            peak_staging_bytes: None,
        }
    }

    pub const fn with_operation(mut self, operation: DeviceOperationKind) -> Self {
        self.operation = Some(operation);
        self
    }

    pub const fn with_stage(mut self, stage: DeviceOperationStage) -> Self {
        self.stage = Some(stage);
        self
    }

    pub const fn with_output_details(
        mut self,
        operation: DeviceOperationKind,
        observed_bytes: usize,
        limit_bytes: usize,
        output_stream: DeviceOutputStream,
    ) -> Self {
        self.operation = Some(operation);
        self.observed_bytes = Some(observed_bytes);
        self.limit_bytes = Some(limit_bytes);
        self.output_stream = Some(output_stream);
        self
    }

    pub const fn with_exit_code(mut self, exit_code: i32) -> Self {
        self.exit_code = Some(exit_code);
        self
    }

    pub const fn with_technical_detail(mut self, detail: DeviceDiagnosticDetail) -> Self {
        self.technical_detail = Some(detail);
        self
    }

    pub const fn with_transfer_details(
        mut self,
        transfer_bytes: usize,
        peak_staging_bytes: usize,
    ) -> Self {
        self.transfer_bytes = Some(transfer_bytes);
        self.peak_staging_bytes = Some(peak_staging_bytes);
        self
    }

    pub const fn safe_message(self) -> &'static str {
        match self.code {
            DeviceErrorCode::AdbNotFound => {
                "Android SDK Platform-Tools was not found. Follow the setup instructions, then refresh."
            }
            DeviceErrorCode::InvalidAdbExecutable => {
                "The discovered ADB executable did not pass validation. Check the SDK Platform-Tools installation."
            }
            DeviceErrorCode::AdbCommandFailed => {
                "Android could not complete this read-only request. SairTrace keeps the device selected unless a separate session check confirms a connection change. Review the operation details before retrying."
            }
            DeviceErrorCode::TimedOut => "ADB did not respond before the request timed out.",
            DeviceErrorCode::Cancelled => "The ADB request was cancelled.",
            DeviceErrorCode::OutputLimitExceeded => {
                "The response exceeded SairTrace's output limit. This section is unavailable or partial; independently successful details remain available."
            }
            DeviceErrorCode::UnsupportedCommand => {
                "This Android version or vendor does not support an optional package-manager command. Available inventory data remains usable."
            }
            DeviceErrorCode::MalformedResponse => {
                "Android returned data SairTrace could not parse. Affected details remain unknown; no permission denial or missing resource is inferred."
            }
            DeviceErrorCode::UnsupportedResponseFormat => {
                "Android returned a response format this version cannot interpret. Affected details remain unsupported, not denied."
            }
            DeviceErrorCode::TooManyDevices => {
                "ADB reported more devices than this application can safely display."
            }
            DeviceErrorCode::TooManyUsers => {
                "This device reports more Android profiles than SairTrace can safely display."
            }
            DeviceErrorCode::NoSuchDevice => {
                "That device is no longer in the current connection list. Refresh and select again."
            }
            DeviceErrorCode::DeviceNotReady => {
                "The selected device is not authorized and ready for read-only inspection."
            }
            DeviceErrorCode::UnsupportedTransport => {
                "This connection type is not supported in this phase. Connect by USB or use a local emulator."
            }
            DeviceErrorCode::SessionIdentityUnavailable => {
                "This ADB version did not provide a stable connection identifier. Update Android SDK Platform-Tools before selecting the device."
            }
            DeviceErrorCode::SelectionRequired => "Select a device before requesting its metadata.",
            DeviceErrorCode::SelectionExpired => {
                "The selected device connection changed. Refresh and select it again."
            }
            DeviceErrorCode::AuthorizationRequired => {
                "Confirm that you own or are authorized to inspect this device before continuing."
            }
            DeviceErrorCode::UserNotAvailable => {
                "That Android profile is no longer available. Refresh the profile list and try again."
            }
            DeviceErrorCode::InventoryLimitExceeded => {
                "This profile has more applications than SairTrace can safely process in one inventory. No partial list was shown."
            }
            DeviceErrorCode::ApkToolsNotFound => {
                "Android SDK Build-Tools with AAPT2 were not found. Install Build-Tools using Android Studio SDK Manager, then retry application details."
            }
            DeviceErrorCode::InvalidPackageId => {
                "This package identifier cannot be used for safe APK inspection. Refresh the application inventory."
            }
            DeviceErrorCode::ApplicationNotInInventory => {
                "This package is no longer present in the selected profile inventory. Refresh and select it again."
            }
            DeviceErrorCode::ApplicationInventoryStale => {
                "This package changed since the inventory was loaded. Refresh the inventory before requesting APK details."
            }
            DeviceErrorCode::ApkNotAccessible => {
                "The selected profile's APK files are not readable through this authorized ADB session."
            }
            DeviceErrorCode::ApkMalformed => {
                "APK metadata could not be read safely. No APK content was executed or installed."
            }
            DeviceErrorCode::ApkLimitExceeded => {
                "This APK set exceeds SairTrace's safe size or resource limits."
            }
            DeviceErrorCode::BuildToolFailed => {
                "AAPT2 could not inspect this APK set. Check the Android SDK Build-Tools installation."
            }
            DeviceErrorCode::Busy => {
                "Another ADB request is already running. Wait or cancel it first."
            }
            DeviceErrorCode::InvalidOperationId => {
                "The ADB operation identifier is invalid or already active."
            }
            DeviceErrorCode::Internal => {
                "SairTrace could not complete this operation. Review the sanitized diagnostic details."
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceSnapshot {
    pub revision: u64,
    pub tool: AdbToolStatus,
    pub devices: Vec<DeviceSummary>,
    pub selected: Option<DeviceId>,
}

pub trait DeviceService: Send + Sync {
    fn refresh(&self, cancellation: &CancellationToken) -> Result<DeviceSnapshot, DeviceError>;

    fn select(
        &self,
        id: DeviceId,
        revision: u64,
        operator_authorized: bool,
    ) -> Result<DeviceSession, DeviceError>;

    fn clear_selection(&self) -> Result<(), DeviceError>;

    fn read_selected_metadata(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<DeviceMetadata, DeviceError>;
}
