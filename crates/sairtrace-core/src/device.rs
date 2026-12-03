use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

#[derive(Clone, Debug)]
pub struct CancellationToken(Arc<AtomicBool>);

impl CancellationToken {
    pub fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self::new()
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
    MalformedResponse,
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
    Busy,
    InvalidOperationId,
    Internal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceError {
    pub code: DeviceErrorCode,
}

impl DeviceError {
    pub const fn new(code: DeviceErrorCode) -> Self {
        Self { code }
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
                "ADB could not complete this read-only request. Refresh the device connection and try again."
            }
            DeviceErrorCode::TimedOut => "ADB did not respond before the request timed out.",
            DeviceErrorCode::Cancelled => "The ADB request was cancelled.",
            DeviceErrorCode::OutputLimitExceeded => {
                "ADB returned more data than this operation allows. The response was discarded."
            }
            DeviceErrorCode::MalformedResponse => {
                "ADB returned data that did not match the expected response format."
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
            DeviceErrorCode::Busy => {
                "Another ADB request is already running. Wait or cancel it first."
            }
            DeviceErrorCode::InvalidOperationId => {
                "The ADB operation identifier is invalid or already active."
            }
            DeviceErrorCode::Internal => {
                "The ADB request could not be completed due to an internal error."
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
