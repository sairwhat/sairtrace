use std::{
    collections::HashMap,
    path::Path,
    sync::{
        Arc, Mutex, TryLockError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use sairtrace_core::application::{
    AndroidUser, AndroidUserId, ApplicationApkMetadata, ApplicationIconMetadata,
    ApplicationIconState, ApplicationInventory, ApplicationInventoryService,
    ApplicationMetadataService, ApplicationUsersSnapshot, InventoryCompleteness, InventoryIssue,
    LocalizedApplicationLabel, Observation,
};
use sairtrace_core::detection::ScanDataSource;
use sairtrace_core::device::{
    AdbToolStatus, CancellationToken, DeviceDiagnosticDetail, DeviceError, DeviceErrorCode,
    DeviceId, DeviceMetadata, DeviceOperationKind, DeviceOperationStage, DeviceOutputStream,
    DeviceService, DeviceSession, DeviceSnapshot, DeviceState, DeviceSummary, DeviceTransport,
    MetadataField, MetadataUnavailableReason,
};
use sairtrace_core::permission::{
    AppOpsMode, ApplicationAppOp, ApplicationPermission, ApplicationPermissionReport,
    ApplicationPermissionService, PermissionEvidence, PermissionEvidenceScope,
    PermissionEvidenceSource, PermissionGrantState, PermissionIssue, PermissionProbeDiagnostic,
    PermissionProbeOperation, PermissionProbeOutcome, PermissionReportCompleteness,
    PermissionReportLimitation, PermissionRequestState, SpecialAccessKind,
    SpecialAccessObservation, SpecialAccessState,
};

use crate::{
    discovery::{AdbExecutable, SdkRoot, default_sdk_roots, locate_adb},
    inventory::{
        combine_packages, parse_launcher_packages, parse_package_dump, parse_package_list,
        parse_users, valid_package_id,
    },
    permissions::{
        ParsedPackagePermissions, app_op_mode, parse_always_on_vpn_package, parse_app_ops,
        parse_device_admin_components, parse_device_idle_exemptions, parse_enabled_components,
        parse_package_permissions,
    },
    process::{
        AdbOperation, ProcessExecutor, ProcessOutput, SecureSettingKey, SystemProcessExecutor,
    },
};

use sairtrace_apk::{ApkAnalysis, ApkAnalyzer, StagedApk};

const MAX_DEVICES: usize = 64;
const MAX_SERIAL_BYTES: usize = 128;
const MAX_TRANSPORT_ID_BYTES: usize = 20;
const MAX_METADATA_BYTES: usize = 128;
const MAX_APK_PATHS: usize = 16;
// Observed Chrome base + splits on the Galaxy A71 total 251,701,469 bytes.
// The 320 MiB aggregate cap covers that package while bounding the operation.
const MAX_APK_TRANSFER_BYTES: usize = 320 * 1024 * 1024;
const MAX_APK_CACHE_ENTRIES: usize = 64;
const MAX_APK_CACHE_BYTES: usize = 8 * 1024 * 1024;
const APK_CACHE_TTL: Duration = Duration::from_secs(10 * 60);
const APK_METADATA_TIMEOUT: Duration = Duration::from_secs(180);
const APPLICATION_PERMISSION_TIMEOUT: Duration = Duration::from_secs(90);
const PERMISSION_CONTEXT_CACHE_TTL: Duration = Duration::from_secs(30);
const MAX_PERMISSION_CONTEXT_CACHE_BYTES: usize = 2 * 1024 * 1024;
const METADATA_PROPERTIES: [(&str, MetadataKey); 4] = [
    ("ro.product.manufacturer", MetadataKey::Manufacturer),
    ("ro.product.model", MetadataKey::Model),
    ("ro.build.version.release", MetadataKey::AndroidRelease),
    ("ro.build.version.sdk", MetadataKey::ApiLevel),
];

fn cancellation_error(cancellation: &CancellationToken) -> DeviceError {
    DeviceError::new(if cancellation.is_timed_out() {
        DeviceErrorCode::TimedOut
    } else {
        DeviceErrorCode::Cancelled
    })
}

fn invalidates_device_session(code: DeviceErrorCode) -> bool {
    matches!(
        code,
        DeviceErrorCode::NoSuchDevice
            | DeviceErrorCode::DeviceNotReady
            | DeviceErrorCode::UnsupportedTransport
            | DeviceErrorCode::SessionIdentityUnavailable
            | DeviceErrorCode::SelectionExpired
            | DeviceErrorCode::AuthorizationRequired
    )
}

fn command_failure_error(
    output: &ProcessOutput,
    operation: DeviceOperationKind,
    stage: DeviceOperationStage,
    stdout_limit: usize,
    stderr_limit: usize,
) -> DeviceError {
    let detail = classify_command_failure(output);
    let code = if detail == DeviceDiagnosticDetail::UnsupportedDeviceCommand {
        DeviceErrorCode::UnsupportedCommand
    } else {
        DeviceErrorCode::AdbCommandFailed
    };
    let (observed, limit, stream) = if output.stderr.is_empty() {
        (
            output.stdout.len(),
            stdout_limit,
            DeviceOutputStream::Stdout,
        )
    } else {
        (
            output.stderr.len(),
            stderr_limit,
            DeviceOutputStream::Stderr,
        )
    };
    let error = DeviceError::new(code)
        .with_stage(stage)
        .with_technical_detail(detail)
        .with_output_details(operation, observed, limit, stream);
    match output.exit_code {
        Some(exit_code) => error.with_exit_code(exit_code),
        None => error,
    }
}

fn classify_command_failure(output: &ProcessOutput) -> DeviceDiagnosticDetail {
    let stderr = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
    let stdout = String::from_utf8_lossy(&output.stdout).to_ascii_lowercase();
    let diagnostic = format!("{stderr}\n{stdout}");
    if diagnostic.contains("exception occurred while executing")
        || diagnostic.contains("java.lang.")
    {
        DeviceDiagnosticDetail::PackageManagerException
    } else if [
        "unknown command",
        "unknown option",
        "unknown subcommand",
        "unsupported command",
        "no such command",
        "command not found",
    ]
    .iter()
    .any(|marker| diagnostic.contains(marker))
    {
        DeviceDiagnosticDetail::UnsupportedDeviceCommand
    } else {
        DeviceDiagnosticDetail::NonZeroCommandExit
    }
}

#[cfg(test)]
mod command_failure_tests {
    use super::*;

    fn output(stderr: &[u8]) -> ProcessOutput {
        ProcessOutput {
            stdout: Vec::new(),
            stderr: stderr.to_vec(),
            success: false,
            exit_code: Some(1),
        }
    }

    #[test]
    fn classifies_explicit_unknown_command_as_unsupported() {
        assert_eq!(
            classify_command_failure(&output(b"Error: unknown command")),
            DeviceDiagnosticDetail::UnsupportedDeviceCommand
        );
    }

    #[test]
    fn generic_missing_package_text_is_not_an_unsupported_command() {
        assert_eq!(
            classify_command_failure(&output(b"Unknown package: com.vendor.missing")),
            DeviceDiagnosticDetail::NonZeroCommandExit
        );
    }
}

fn next_apk_transfer_total(
    current: usize,
    next: usize,
    request_limit: usize,
) -> Result<usize, DeviceError> {
    current
        .checked_add(next)
        .filter(|total| *total <= request_limit.min(MAX_APK_TRANSFER_BYTES))
        .ok_or_else(|| DeviceError::new(DeviceErrorCode::ApkLimitExceeded))
}

fn remaining_apk_transfer_limit(
    current: usize,
    request_limit: usize,
) -> Result<usize, DeviceError> {
    let remaining = request_limit
        .min(MAX_APK_TRANSFER_BYTES)
        .checked_sub(current)
        .filter(|remaining| *remaining > 0)
        .ok_or_else(|| DeviceError::new(DeviceErrorCode::ApkLimitExceeded))?;
    Ok(remaining.min(crate::process::MAX_APK_OUTPUT))
}

fn map_apk_transfer_limit(error: DeviceError) -> DeviceError {
    if error.code != DeviceErrorCode::OutputLimitExceeded {
        return error;
    }
    match (
        error.operation,
        error.observed_bytes,
        error.limit_bytes,
        error.output_stream,
    ) {
        (Some(operation), Some(observed), Some(limit), Some(stream)) => {
            DeviceError::new(DeviceErrorCode::ApkLimitExceeded)
                .with_output_details(operation, observed, limit, stream)
        }
        _ => DeviceError::new(DeviceErrorCode::ApkLimitExceeded),
    }
}

pub struct AdbDeviceService {
    sdk_roots: Result<Vec<SdkRoot>, DeviceError>,
    executor: Arc<dyn ProcessExecutor>,
    operation_gate: Mutex<()>,
    selection_gate: Mutex<()>,
    catalog: Mutex<CatalogState>,
    inventory_snapshots: Mutex<HashMap<InventorySnapshotKey, HashMap<String, PackageIdentity>>>,
    installer_list_unsupported: Mutex<HashMap<(u64, u64), DeviceError>>,
    metadata_cache: Mutex<HashMap<MetadataCacheKey, CachedMetadata>>,
    permission_context_cache: Mutex<Option<CachedPermissionContext>>,
    apk_analyzer: Arc<dyn ApkInspector>,
    next_device_id: AtomicU64,
}

pub(crate) trait ApkInspector: Send + Sync {
    fn analyze_apk_file(
        &self,
        apk_path: &Path,
        expected_package_id: &str,
        cancellation: &CancellationToken,
    ) -> Result<ApkAnalysis, DeviceError>;
}

impl ApkInspector for ApkAnalyzer {
    fn analyze_apk_file(
        &self,
        apk_path: &Path,
        expected_package_id: &str,
        cancellation: &CancellationToken,
    ) -> Result<ApkAnalysis, DeviceError> {
        ApkAnalyzer::analyze_apk_file(self, apk_path, expected_package_id, cancellation)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct InventorySnapshotKey {
    device_id: u64,
    revision: u64,
    user_id: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct PackageIdentity {
    version_code: Option<u64>,
    last_update_time: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct MetadataCacheKey {
    inventory: InventorySnapshotKey,
    package_id: String,
    identity: PackageIdentity,
}

struct CachedMetadata {
    value: ApplicationApkMetadata,
    expires_at: Instant,
    last_used: Instant,
    size: usize,
}

#[derive(Clone)]
struct PermissionProfileContext {
    accessibility_settings: Observation<Vec<String>>,
    notification_settings: Observation<Vec<String>>,
    admin_components: Observation<Vec<String>>,
    vpn_setting: Observation<Option<String>>,
    battery_exemptions: Observation<Vec<String>>,
    issues: Vec<PermissionIssue>,
    diagnostics: Vec<PermissionProbeDiagnostic>,
}

#[derive(Clone, Copy)]
struct PermissionProbeTarget<'a> {
    executor: &'a dyn ProcessExecutor,
    executable: &'a Path,
    serial: &'a str,
    transport_id: &'a str,
    user_id: AndroidUserId,
    cancellation: &'a CancellationToken,
}

type PackagePermissionRead = (
    Option<ParsedPackagePermissions>,
    Observation<Vec<ApplicationPermission>>,
    ProbeStatus,
);

struct CachedPermissionContext {
    key: InventorySnapshotKey,
    value: PermissionProfileContext,
    expires_at: Instant,
    size: usize,
}

impl Default for AdbDeviceService {
    fn default() -> Self {
        Self::new()
    }
}

impl AdbDeviceService {
    pub fn new() -> Self {
        Self::with_executor(default_sdk_roots(), Arc::new(SystemProcessExecutor))
    }

    pub(crate) fn with_executor(
        sdk_roots: Result<Vec<SdkRoot>, DeviceError>,
        executor: Arc<dyn ProcessExecutor>,
    ) -> Self {
        Self::with_services(sdk_roots, executor, Arc::new(ApkAnalyzer::new()))
    }

    pub(crate) fn with_services(
        sdk_roots: Result<Vec<SdkRoot>, DeviceError>,
        executor: Arc<dyn ProcessExecutor>,
        apk_analyzer: Arc<dyn ApkInspector>,
    ) -> Self {
        Self {
            sdk_roots,
            executor,
            operation_gate: Mutex::new(()),
            selection_gate: Mutex::new(()),
            catalog: Mutex::new(CatalogState::default()),
            inventory_snapshots: Mutex::new(HashMap::new()),
            installer_list_unsupported: Mutex::new(HashMap::new()),
            metadata_cache: Mutex::new(HashMap::new()),
            permission_context_cache: Mutex::new(None),
            apk_analyzer,
            next_device_id: AtomicU64::new(1),
        }
    }

    fn lock_operation(&self) -> Result<std::sync::MutexGuard<'_, ()>, DeviceError> {
        match self.operation_gate.try_lock() {
            Ok(guard) => Ok(guard),
            Err(TryLockError::WouldBlock) => Err(DeviceError::new(DeviceErrorCode::Busy)),
            Err(TryLockError::Poisoned(_)) => Err(DeviceError::new(DeviceErrorCode::Internal)),
        }
    }

    fn lock_selection_change(&self) -> Result<std::sync::MutexGuard<'_, ()>, DeviceError> {
        match self.selection_gate.try_lock() {
            Ok(guard) => Ok(guard),
            Err(TryLockError::WouldBlock) => Err(DeviceError::new(DeviceErrorCode::Busy)),
            Err(TryLockError::Poisoned(_)) => Err(DeviceError::new(DeviceErrorCode::Internal)),
        }
    }

    /// Keeps the explicitly selected device session fixed for the lifetime of
    /// a multi-step scan. Selection and refresh commands fail as Busy while
    /// this guard is held; read operations still perform their transport-ID
    /// checks before and after each probe.
    pub fn lock_scan_selection(&self) -> Result<std::sync::MutexGuard<'_, ()>, DeviceError> {
        self.lock_selection_change()
    }

    fn validate_tool(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<(AdbExecutable, AdbToolStatus), DeviceError> {
        if cancellation.is_cancelled() {
            return Err(cancellation_error(cancellation));
        }
        let roots = self.sdk_roots.as_ref().map_err(|error| *error)?;
        let executable = locate_adb(roots)?;
        let output = self
            .executor
            .run(&executable.path, AdbOperation::Version, cancellation)?;
        if !output.success {
            return Err(DeviceError::new(DeviceErrorCode::InvalidAdbExecutable));
        }

        let version = parse_adb_version(&output.stdout)?;
        let status = AdbToolStatus {
            version,
            source: executable.source,
        };
        Ok((executable, status))
    }

    fn read_device_list(
        &self,
        executable: &Path,
        cancellation: &CancellationToken,
    ) -> Result<Vec<ParsedDevice>, DeviceError> {
        let output = self
            .executor
            .run(executable, AdbOperation::ListDevices, cancellation)?;
        if !output.success {
            return Err(DeviceError::new(DeviceErrorCode::AdbCommandFailed));
        }
        parse_device_list(&output.stdout)
    }

    fn refresh_inner(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<(AdbToolStatus, Vec<ParsedDevice>), DeviceError> {
        let (executable, tool) = self.validate_tool(cancellation)?;
        let devices = self.read_device_list(&executable.path, cancellation)?;
        Ok((tool, devices))
    }

    fn update_catalog(
        &self,
        tool: AdbToolStatus,
        mut parsed: Vec<ParsedDevice>,
    ) -> Result<DeviceSnapshot, DeviceError> {
        parsed.sort_by(|left, right| left.serial.0.cmp(&right.serial.0));

        let mut catalog = self
            .catalog
            .lock()
            .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?;
        let previous_devices = catalog.devices.clone();
        let old_devices: HashMap<DeviceSerial, InternalDevice> = previous_devices
            .iter()
            .cloned()
            .map(|device| (device.serial.clone(), device))
            .collect();

        let mut devices = Vec::with_capacity(parsed.len());
        for parsed_device in parsed {
            let previous = old_devices.get(&parsed_device.serial);
            let id = match previous {
                Some(device)
                    if device.summary.state == parsed_device.state
                        && device.summary.transport == parsed_device.transport
                        && device.transport_id == parsed_device.transport_id =>
                {
                    device.summary.id
                }
                _ => self.allocate_device_id()?,
            };
            let session_identity_available = parsed_device.transport_id.is_some();
            let identity_hint = device_identity_hint(&parsed_device.serial, id);
            devices.push(InternalDevice {
                serial: parsed_device.serial,
                transport_id: parsed_device.transport_id,
                summary: DeviceSummary {
                    id,
                    state: parsed_device.state,
                    transport: parsed_device.transport,
                    session_identity_available,
                    identity_hint,
                    model_hint: parsed_device.model_hint,
                    product_hint: parsed_device.product_hint,
                },
            });
        }

        let changed = !summaries_equal(&previous_devices, &devices);
        if changed {
            catalog.revision = catalog
                .revision
                .checked_add(1)
                .ok_or_else(|| DeviceError::new(DeviceErrorCode::Internal))?;
            catalog.selected = None;
            self.clear_session_bound_caches();
        }
        catalog.devices = devices;

        Ok(DeviceSnapshot {
            revision: catalog.revision,
            tool,
            devices: catalog
                .devices
                .iter()
                .map(|device| device.summary.clone())
                .collect(),
            selected: catalog.selected.as_ref().map(|session| session.device_id),
        })
    }

    fn allocate_device_id(&self) -> Result<DeviceId, DeviceError> {
        let value = self
            .next_device_id
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                current.checked_add(1)
            })
            .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?;
        Ok(DeviceId::from_raw(value))
    }

    fn invalidate_selection(&self) {
        if let Ok(mut catalog) = self.catalog.lock() {
            catalog.selected = None;
        }
        self.clear_session_bound_caches();
    }

    fn clear_session_bound_caches(&self) {
        if let Ok(mut snapshots) = self.inventory_snapshots.lock() {
            snapshots.clear();
        }
        if let Ok(mut cache) = self.metadata_cache.lock() {
            cache.clear();
        }
        if let Ok(mut cache) = self.permission_context_cache.lock() {
            *cache = None;
        }
        if let Ok(mut cache) = self.installer_list_unsupported.lock() {
            cache.clear();
        }
    }

    fn installer_listing_failure(
        &self,
        session: &DeviceSession,
    ) -> Result<Option<DeviceError>, DeviceError> {
        self.installer_list_unsupported
            .lock()
            .map(|cache| {
                cache
                    .get(&(session.device_id.raw(), session.revision))
                    .copied()
            })
            .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))
    }

    fn remember_installer_listing_unsupported(
        &self,
        session: &DeviceSession,
        error: DeviceError,
    ) -> Result<(), DeviceError> {
        self.installer_list_unsupported
            .lock()
            .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?
            .insert((session.device_id.raw(), session.revision), error);
        Ok(())
    }

    /// Keep a selected session after an ordinary read failure unless an
    /// independent, freshly pinned ADB device-list check proves that it changed.
    fn reconcile_selection_after_error(&self, error: DeviceError) -> DeviceError {
        if invalidates_device_session(error.code) {
            self.invalidate_selection();
            return error;
        }
        if matches!(
            error.code,
            DeviceErrorCode::Cancelled
                | DeviceErrorCode::TimedOut
                | DeviceErrorCode::Busy
                | DeviceErrorCode::SelectionRequired
                | DeviceErrorCode::UserNotAvailable
        ) {
            return error;
        }

        let validation = CancellationToken::new().with_timeout(Duration::from_secs(9));
        match self.selected_inventory_target(&validation) {
            Ok(_) => error,
            Err(session_error) if invalidates_device_session(session_error.code) => {
                self.invalidate_selection();
                session_error
            }
            Err(_) => error,
        }
    }

    fn remember_inventory(&self, inventory: &ApplicationInventory) -> Result<(), DeviceError> {
        let key = InventorySnapshotKey {
            device_id: inventory.device_id.raw(),
            revision: inventory.session_revision,
            user_id: inventory.user.id.raw(),
        };
        let identities = inventory
            .applications
            .iter()
            .map(|application| {
                let version_code = match application.version_code {
                    Observation::Available(value) => Some(value),
                    _ => None,
                };
                let last_update_time = match &application.last_update_time {
                    Observation::Available(value) => Some(value.clone()),
                    _ => None,
                };
                (
                    application.package_id.clone(),
                    PackageIdentity {
                        version_code,
                        last_update_time,
                    },
                )
            })
            .collect::<HashMap<_, _>>();

        let mut snapshots = self
            .inventory_snapshots
            .lock()
            .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?;
        snapshots.retain(|snapshot, _| {
            snapshot.device_id == key.device_id && snapshot.revision == key.revision
        });
        snapshots.insert(key.clone(), identities.clone());
        drop(snapshots);
        self.metadata_cache
            .lock()
            .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?
            .retain(|cache_key, _| {
                if cache_key.inventory.device_id != key.device_id
                    || cache_key.inventory.revision != key.revision
                    || cache_key.inventory.user_id != key.user_id
                {
                    return false;
                }
                identities.get(&cache_key.package_id) == Some(&cache_key.identity)
            });
        Ok(())
    }

    fn read_metadata_field(
        &self,
        executable: &Path,
        serial: &DeviceSerial,
        transport_id: &TransportSessionId,
        property: &'static str,
        key: MetadataKey,
        cancellation: &CancellationToken,
    ) -> Result<MetadataField, DeviceError> {
        if cancellation.is_cancelled() {
            return Err(cancellation_error(cancellation));
        }
        let output = self.executor.run(
            executable,
            AdbOperation::ReadProperty {
                serial: serial.as_str(),
                transport_id: transport_id.as_str(),
                property,
            },
            cancellation,
        )?;
        if !output.success {
            return Err(DeviceError::new(DeviceErrorCode::AdbCommandFailed));
        }
        Ok(parse_metadata_value(&output.stdout, key))
    }
}

impl DeviceService for AdbDeviceService {
    fn refresh(&self, cancellation: &CancellationToken) -> Result<DeviceSnapshot, DeviceError> {
        let _selection_change = self.lock_selection_change()?;
        let _operation = self.lock_operation()?;
        let result = self.refresh_inner(cancellation);
        match result {
            Ok((tool, devices)) => self.update_catalog(tool, devices),
            // A failed host refresh does not prove that the remembered device
            // disappeared. A successful device-list response updates the
            // catalog and invalidates changed sessions in `update_catalog`.
            Err(error) => Err(error),
        }
    }

    fn select(
        &self,
        id: DeviceId,
        revision: u64,
        operator_authorized: bool,
    ) -> Result<DeviceSession, DeviceError> {
        let _selection_change = self.lock_selection_change()?;
        let _operation = self.lock_operation()?;
        let mut catalog = self
            .catalog
            .lock()
            .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?;

        if catalog.revision != revision {
            return Err(DeviceError::new(DeviceErrorCode::SelectionExpired));
        }
        let Some(device) = catalog
            .devices
            .iter()
            .find(|device| device.summary.id == id)
        else {
            return Err(DeviceError::new(DeviceErrorCode::NoSuchDevice));
        };
        if device.summary.state != DeviceState::Ready {
            return Err(DeviceError::new(DeviceErrorCode::DeviceNotReady));
        }
        if !matches!(
            device.summary.transport,
            DeviceTransport::Usb | DeviceTransport::Emulator
        ) {
            return Err(DeviceError::new(DeviceErrorCode::UnsupportedTransport));
        }
        if !operator_authorized {
            return Err(DeviceError::new(DeviceErrorCode::AuthorizationRequired));
        }
        if device.transport_id.is_none() {
            return Err(DeviceError::new(
                DeviceErrorCode::SessionIdentityUnavailable,
            ));
        }

        let session = DeviceSession::new(id, revision, true);
        catalog.selected = Some(session.clone());
        self.clear_session_bound_caches();
        Ok(session)
    }

    fn clear_selection(&self) -> Result<(), DeviceError> {
        let _selection_change = self.lock_selection_change()?;
        let mut catalog = self
            .catalog
            .lock()
            .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?;
        catalog.selected = None;
        self.clear_session_bound_caches();
        Ok(())
    }

    fn read_selected_metadata(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<DeviceMetadata, DeviceError> {
        let _operation = self.lock_operation()?;
        let (session, serial, transport_id) = {
            let catalog = self
                .catalog
                .lock()
                .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?;
            let Some(session) = catalog.selected.as_ref() else {
                return Err(DeviceError::new(DeviceErrorCode::SelectionRequired));
            };
            if session.revision != catalog.revision {
                return Err(DeviceError::new(DeviceErrorCode::SelectionExpired));
            }
            if !session.operator_authorized() {
                return Err(DeviceError::new(DeviceErrorCode::AuthorizationRequired));
            }
            let Some(device) = catalog
                .devices
                .iter()
                .find(|device| device.summary.id == session.device_id)
            else {
                return Err(DeviceError::new(DeviceErrorCode::SelectionExpired));
            };
            if device.summary.state != DeviceState::Ready {
                return Err(DeviceError::new(DeviceErrorCode::DeviceNotReady));
            }
            if !matches!(
                device.summary.transport,
                DeviceTransport::Usb | DeviceTransport::Emulator
            ) {
                return Err(DeviceError::new(DeviceErrorCode::UnsupportedTransport));
            }
            let Some(transport_id) = device.transport_id.as_ref() else {
                return Err(DeviceError::new(
                    DeviceErrorCode::SessionIdentityUnavailable,
                ));
            };
            (session.clone(), device.serial.clone(), transport_id.clone())
        };

        let result =
            self.read_selected_metadata_inner(&session, &serial, &transport_id, cancellation);
        result.map_err(|error| self.reconcile_selection_after_error(error))
    }
}

impl AdbDeviceService {
    fn read_selected_metadata_inner(
        &self,
        session: &DeviceSession,
        serial: &DeviceSerial,
        transport_id: &TransportSessionId,
        cancellation: &CancellationToken,
    ) -> Result<DeviceMetadata, DeviceError> {
        let (executable, _) = self.validate_tool(cancellation)?;
        self.verify_inventory_session(
            &executable.path,
            session,
            serial,
            transport_id,
            cancellation,
        )?;

        let mut fields = Vec::with_capacity(METADATA_PROPERTIES.len());
        for (property, key) in METADATA_PROPERTIES {
            if cancellation.is_cancelled() {
                return Err(cancellation_error(cancellation));
            }
            fields.push((
                key,
                self.read_metadata_field(
                    &executable.path,
                    serial,
                    transport_id,
                    property,
                    key,
                    cancellation,
                )?,
            ));
        }

        self.verify_inventory_session(
            &executable.path,
            session,
            serial,
            transport_id,
            cancellation,
        )?;
        Ok(DeviceMetadata {
            manufacturer: take_metadata(&mut fields, MetadataKey::Manufacturer)?,
            model: take_metadata(&mut fields, MetadataKey::Model)?,
            android_release: take_metadata(&mut fields, MetadataKey::AndroidRelease)?,
            api_level: take_metadata(&mut fields, MetadataKey::ApiLevel)?,
        })
    }

    fn current_revision(&self) -> Result<u64, DeviceError> {
        self.catalog
            .lock()
            .map(|catalog| catalog.revision)
            .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))
    }

    fn session_is_current(&self, session: &DeviceSession) -> Result<bool, DeviceError> {
        self.catalog
            .lock()
            .map(|catalog| {
                catalog.revision == session.revision && catalog.selected.as_ref() == Some(session)
            })
            .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))
    }

    fn selected_inventory_target(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<
        (
            DeviceSession,
            DeviceSerial,
            TransportSessionId,
            AdbExecutable,
        ),
        DeviceError,
    > {
        if cancellation.is_cancelled() {
            return Err(cancellation_error(cancellation));
        }
        let (session, serial, transport_id) = {
            let catalog = self
                .catalog
                .lock()
                .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?;
            let session = catalog
                .selected
                .as_ref()
                .ok_or_else(|| DeviceError::new(DeviceErrorCode::SelectionRequired))?;
            if session.revision != catalog.revision {
                return Err(DeviceError::new(DeviceErrorCode::SelectionExpired));
            }
            if !session.operator_authorized() {
                return Err(DeviceError::new(DeviceErrorCode::AuthorizationRequired));
            }
            let device = catalog
                .devices
                .iter()
                .find(|device| device.summary.id == session.device_id)
                .ok_or_else(|| DeviceError::new(DeviceErrorCode::SelectionExpired))?;
            if device.summary.state != DeviceState::Ready
                || !matches!(
                    device.summary.transport,
                    DeviceTransport::Usb | DeviceTransport::Emulator
                )
            {
                return Err(DeviceError::new(DeviceErrorCode::DeviceNotReady));
            }
            let transport_id = device
                .transport_id
                .clone()
                .ok_or_else(|| DeviceError::new(DeviceErrorCode::SessionIdentityUnavailable))?;
            (session.clone(), device.serial.clone(), transport_id)
        };
        let (executable, _) = self.validate_tool(cancellation)?;
        self.verify_inventory_session(
            &executable.path,
            &session,
            &serial,
            &transport_id,
            cancellation,
        )?;
        Ok((session, serial, transport_id, executable))
    }

    fn verify_inventory_session(
        &self,
        executable: &Path,
        session: &DeviceSession,
        serial: &DeviceSerial,
        transport_id: &TransportSessionId,
        cancellation: &CancellationToken,
    ) -> Result<(), DeviceError> {
        if cancellation.is_cancelled() {
            return Err(cancellation_error(cancellation));
        }
        let current_devices = self.read_device_list(executable, cancellation)?;
        let Some(current) = current_devices
            .iter()
            .find(|device| device.serial == *serial)
        else {
            return Err(DeviceError::new(DeviceErrorCode::NoSuchDevice));
        };
        if current.state == DeviceState::Unauthorized {
            return Err(DeviceError::new(DeviceErrorCode::AuthorizationRequired));
        }
        if current.state != DeviceState::Ready {
            return Err(DeviceError::new(DeviceErrorCode::DeviceNotReady));
        }
        if !matches!(
            current.transport,
            DeviceTransport::Usb | DeviceTransport::Emulator
        ) {
            return Err(DeviceError::new(DeviceErrorCode::UnsupportedTransport));
        }
        if current.transport_id.is_none() {
            return Err(DeviceError::new(
                DeviceErrorCode::SessionIdentityUnavailable,
            ));
        }
        if current.transport_id.as_ref() != Some(transport_id)
            || session.revision != self.current_revision()?
            || !self.session_is_current(session)?
        {
            return Err(DeviceError::new(DeviceErrorCode::SelectionExpired));
        }
        Ok(())
    }

    fn read_users_for_target(
        &self,
        executable: &Path,
        serial: &DeviceSerial,
        transport_id: &TransportSessionId,
        cancellation: &CancellationToken,
    ) -> Result<Vec<AndroidUser>, DeviceError> {
        let operation = AdbOperation::ListUsers {
            serial: serial.as_str(),
            transport_id: transport_id.as_str(),
        };
        let output = self.executor.run(executable, operation, cancellation)?;
        if !output.success {
            return Err(command_failure_error(
                &output,
                DeviceOperationKind::ListUsers,
                DeviceOperationStage::ProfileListing,
                operation.max_output_bytes(),
                operation.max_stderr_bytes(),
            ));
        }
        parse_users(&output.stdout).map_err(|error| {
            error
                .with_output_details(
                    DeviceOperationKind::ListUsers,
                    output.stdout.len(),
                    operation.max_output_bytes(),
                    DeviceOutputStream::Stdout,
                )
                .with_stage(DeviceOperationStage::ProfileListing)
        })
    }

    fn read_inventory_inner(
        &self,
        user_id: AndroidUserId,
        cancellation: &CancellationToken,
    ) -> Result<ApplicationInventory, DeviceError> {
        let (session, serial, transport_id, executable) =
            self.selected_inventory_target(cancellation)?;
        let users =
            self.read_users_for_target(&executable.path, &serial, &transport_id, cancellation)?;
        let user = users
            .into_iter()
            .find(|user| user.id == user_id)
            .ok_or_else(|| DeviceError::new(DeviceErrorCode::UserNotAvailable))?;

        let cached_installer_failure = self.installer_listing_failure(&session)?;
        let mut inventory_diagnostics = Vec::new();
        let (mut packages, installer_metadata_unavailable) =
            if let Some(failure) = cached_installer_failure {
                let package_operation = AdbOperation::ListPackages {
                    serial: serial.as_str(),
                    transport_id: transport_id.as_str(),
                    user_id: user_id.raw(),
                    include_installer: false,
                };
                let output =
                    self.executor
                        .run(&executable.path, package_operation, cancellation)?;
                if !output.success {
                    return Err(command_failure_error(
                        &output,
                        DeviceOperationKind::ListPackages,
                        DeviceOperationStage::InventoryRead,
                        package_operation.max_output_bytes(),
                        package_operation.max_stderr_bytes(),
                    ));
                }
                let packages = parse_package_list(&output.stdout).map_err(|error| {
                    error
                        .with_output_details(
                            DeviceOperationKind::ListPackages,
                            output.stdout.len(),
                            package_operation.max_output_bytes(),
                            DeviceOutputStream::Stdout,
                        )
                        .with_stage(DeviceOperationStage::InventoryRead)
                })?;
                inventory_diagnostics.push(failure);
                (packages, true)
            } else {
                let package_operation = AdbOperation::ListPackages {
                    serial: serial.as_str(),
                    transport_id: transport_id.as_str(),
                    user_id: user_id.raw(),
                    include_installer: true,
                };
                let output =
                    self.executor
                        .run(&executable.path, package_operation, cancellation)?;
                if output.success {
                    let packages = parse_package_list(&output.stdout).map_err(|error| {
                        error
                            .with_output_details(
                                DeviceOperationKind::ListPackagesWithInstallerMetadata,
                                output.stdout.len(),
                                package_operation.max_output_bytes(),
                                DeviceOutputStream::Stdout,
                            )
                            .with_stage(DeviceOperationStage::InventoryRead)
                    })?;
                    (packages, false)
                } else {
                    let failure = command_failure_error(
                        &output,
                        DeviceOperationKind::ListPackagesWithInstallerMetadata,
                        DeviceOperationStage::InventoryRead,
                        package_operation.max_output_bytes(),
                        package_operation.max_stderr_bytes(),
                    );
                    if !matches!(
                        failure.technical_detail,
                        Some(
                            DeviceDiagnosticDetail::PackageManagerException
                                | DeviceDiagnosticDetail::UnsupportedDeviceCommand
                        )
                    ) {
                        return Err(failure);
                    }

                    // A PackageManager shell exception can be caused by optional
                    // installer attribution on older/OEM builds. Confirm the same
                    // selected transport before attempting the narrower query.
                    self.verify_inventory_session(
                        &executable.path,
                        &session,
                        &serial,
                        &transport_id,
                        cancellation,
                    )?;

                    let fallback_operation = AdbOperation::ListPackages {
                        serial: serial.as_str(),
                        transport_id: transport_id.as_str(),
                        user_id: user_id.raw(),
                        include_installer: false,
                    };
                    let fallback =
                        self.executor
                            .run(&executable.path, fallback_operation, cancellation)?;
                    if !fallback.success {
                        return Err(command_failure_error(
                            &fallback,
                            DeviceOperationKind::ListPackages,
                            DeviceOperationStage::InventoryRead,
                            fallback_operation.max_output_bytes(),
                            fallback_operation.max_stderr_bytes(),
                        ));
                    }
                    let packages = parse_package_list(&fallback.stdout).map_err(|error| {
                        error
                            .with_output_details(
                                DeviceOperationKind::ListPackages,
                                fallback.stdout.len(),
                                fallback_operation.max_output_bytes(),
                                DeviceOutputStream::Stdout,
                            )
                            .with_stage(DeviceOperationStage::InventoryRead)
                    })?;
                    self.remember_installer_listing_unsupported(&session, failure)?;
                    inventory_diagnostics.push(failure);
                    (packages, true)
                }
            };
        if installer_metadata_unavailable {
            for package in &mut packages {
                package.installer_package = Observation::Unavailable;
            }
        }

        let detail_operation = AdbOperation::DumpPackages {
            serial: serial.as_str(),
            transport_id: transport_id.as_str(),
        };
        let (details, detail_diagnostic) = parse_optional_output(
            self.executor
                .run(&executable.path, detail_operation, cancellation),
            parse_package_dump,
            user_id,
            cancellation,
            OptionalOutputContext {
                operation: DeviceOperationKind::DumpPackages,
                stage: DeviceOperationStage::InventoryRead,
                stdout_limit: detail_operation.max_output_bytes(),
                stderr_limit: detail_operation.max_stderr_bytes(),
            },
        )?;
        if let Some(diagnostic) = detail_diagnostic {
            inventory_diagnostics.push(diagnostic);
        }

        let launcher_operation = AdbOperation::QueryLaunchers {
            serial: serial.as_str(),
            transport_id: transport_id.as_str(),
            user_id: user_id.raw(),
        };
        let (launchers, launcher_diagnostic) = parse_optional_output(
            self.executor
                .run(&executable.path, launcher_operation, cancellation),
            |bytes, _| parse_launcher_packages(bytes),
            user_id,
            cancellation,
            OptionalOutputContext {
                operation: DeviceOperationKind::QueryLaunchers,
                stage: DeviceOperationStage::InventoryRead,
                stdout_limit: launcher_operation.max_output_bytes(),
                stderr_limit: launcher_operation.max_stderr_bytes(),
            },
        )?;
        if let Some(diagnostic) = launcher_diagnostic {
            inventory_diagnostics.push(diagnostic);
        }

        self.verify_inventory_session(
            &executable.path,
            &session,
            &serial,
            &transport_id,
            cancellation,
        )?;
        let (applications, mut completeness, mut issues) =
            combine_packages(packages, details.as_ref(), launchers.as_ref());
        if installer_metadata_unavailable {
            completeness = InventoryCompleteness::Partial;
            issues.push(InventoryIssue::InstallerMetadataUnavailable);
        }
        let inventory = ApplicationInventory {
            device_id: session.device_id,
            session_revision: session.revision,
            user,
            applications,
            completeness,
            issues,
            diagnostics: inventory_diagnostics,
        };
        self.remember_inventory(&inventory)?;
        Ok(inventory)
    }

    fn cached_package_identity(
        &self,
        session: &DeviceSession,
        user_id: AndroidUserId,
        package_id: &str,
    ) -> Result<PackageIdentity, DeviceError> {
        let key = InventorySnapshotKey {
            device_id: session.device_id.raw(),
            revision: session.revision,
            user_id: user_id.raw(),
        };
        self.inventory_snapshots
            .lock()
            .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?
            .get(&key)
            .and_then(|snapshot| snapshot.get(package_id))
            .cloned()
            .ok_or_else(|| DeviceError::new(DeviceErrorCode::ApplicationNotInInventory))
    }

    fn cached_metadata(
        &self,
        key: &MetadataCacheKey,
    ) -> Result<Option<ApplicationApkMetadata>, DeviceError> {
        let now = Instant::now();
        let mut cache = self
            .metadata_cache
            .lock()
            .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?;
        cache.retain(|_, value| value.expires_at > now);
        if let Some(entry) = cache.get_mut(key) {
            entry.last_used = now;
            return Ok(Some(entry.value.clone()));
        }
        Ok(None)
    }

    fn cache_metadata(
        &self,
        key: MetadataCacheKey,
        metadata: ApplicationApkMetadata,
    ) -> Result<(), DeviceError> {
        let size = metadata_size(&metadata);
        if size > MAX_APK_CACHE_BYTES {
            return Ok(());
        }
        let now = Instant::now();
        let mut cache = self
            .metadata_cache
            .lock()
            .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?;
        cache.retain(|_, value| value.expires_at > now);
        while cache.len() >= MAX_APK_CACHE_ENTRIES
            || cache
                .values()
                .map(|entry| entry.size)
                .sum::<usize>()
                .saturating_add(size)
                > MAX_APK_CACHE_BYTES
        {
            let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            cache.remove(&oldest);
        }
        cache.insert(
            key,
            CachedMetadata {
                value: metadata,
                expires_at: now + APK_CACHE_TTL,
                last_used: now,
                size,
            },
        );
        Ok(())
    }

    fn read_permissions_inner(
        &self,
        user_id: AndroidUserId,
        package_id: &str,
        cancellation: &CancellationToken,
    ) -> Result<ApplicationPermissionReport, DeviceError> {
        let operation_cancellation = cancellation.with_timeout(APPLICATION_PERMISSION_TIMEOUT);
        let cancellation = &operation_cancellation;
        if !valid_package_id(package_id) {
            return Err(DeviceError::new(DeviceErrorCode::InvalidPackageId));
        }

        let (session, serial, transport_id, executable) =
            self.selected_inventory_target(cancellation)?;
        let users =
            self.read_users_for_target(&executable.path, &serial, &transport_id, cancellation)?;
        if !users.iter().any(|user| user.id == user_id) {
            return Err(DeviceError::new(DeviceErrorCode::UserNotAvailable));
        }
        self.cached_package_identity(&session, user_id, package_id)?;
        let inventory_key = InventorySnapshotKey {
            device_id: session.device_id.raw(),
            revision: session.revision,
            user_id: user_id.raw(),
        };
        let target = PermissionProbeTarget {
            executor: self.executor.as_ref(),
            executable: &executable.path,
            serial: serial.as_str(),
            transport_id: transport_id.as_str(),
            user_id,
            cancellation,
        };

        let mut issues = Vec::new();
        let mut diagnostics = Vec::new();
        let (package_data, permissions, package_status) =
            read_package_permission_data(&target, package_id, &mut issues, &mut diagnostics)?;
        let (app_ops, _) =
            read_application_app_ops(&target, package_id, &mut issues, &mut diagnostics)?;

        let profile_context = self.read_permission_profile_context(&inventory_key, &target)?;
        issues.extend(profile_context.issues.iter().copied());
        diagnostics.extend(profile_context.diagnostics.iter().cloned());

        let results = PermissionProbeResults {
            package_data,
            package_status,
            permissions,
            app_ops,
            accessibility_settings: profile_context.accessibility_settings,
            notification_settings: profile_context.notification_settings,
            admin_components: profile_context.admin_components,
            vpn_setting: profile_context.vpn_setting,
            battery_exemptions: profile_context.battery_exemptions,
        };
        let special_access = build_special_access(&results, package_id);

        self.verify_inventory_session(
            &executable.path,
            &session,
            &serial,
            &transport_id,
            cancellation,
        )?;

        let complete = matches!(&results.permissions, Observation::Available(_))
            && requested_grants_are_known(&results.permissions)
            && matches!(&results.app_ops, Observation::Available(_))
            && !matches!(&results.app_ops, Observation::Available(operations) if operations.iter().any(|operation| operation.mode == AppOpsMode::Unknown))
            && special_access.iter().all(|item| {
                matches!(item.state, Observation::Available(_))
                    && (item.kind == SpecialAccessKind::BatteryOptimizationExemption
                        || matches!(item.declared, Observation::Available(_)))
            })
            && issues.is_empty();
        Ok(ApplicationPermissionReport {
            device_id: session.device_id,
            session_revision: session.revision,
            user_id,
            package_id: package_id.to_owned(),
            permissions: results.permissions,
            app_ops: results.app_ops,
            special_access,
            completeness: if complete {
                PermissionReportCompleteness::Complete
            } else {
                PermissionReportCompleteness::Partial
            },
            issues,
            diagnostics,
            limitations: vec![
                PermissionReportLimitation::AndroidTextOutputVariesByVersionAndOem,
                PermissionReportLimitation::SpecialServiceDeclarationMayBeUnobservable,
                PermissionReportLimitation::AppOpsMayBeSharedByUid,
                PermissionReportLimitation::BatteryOptimizationListIsDeviceWide,
                PermissionReportLimitation::AlwaysOnVpnConfigurationDoesNotProveActiveTunnel,
            ],
        })
    }

    fn read_permission_profile_context(
        &self,
        key: &InventorySnapshotKey,
        target: &PermissionProbeTarget<'_>,
    ) -> Result<PermissionProfileContext, DeviceError> {
        let now = Instant::now();
        if let Some(cached) = self
            .permission_context_cache
            .lock()
            .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?
            .as_ref()
            .filter(|cached| {
                cached.key == *key
                    && cached.expires_at > now
                    && cached.size <= MAX_PERMISSION_CONTEXT_CACHE_BYTES
            })
        {
            return Ok(cached.value.clone());
        }

        let mut issues = Vec::new();
        let mut diagnostics = Vec::new();
        let (accessibility_settings, _) =
            read_accessibility_settings(target, &mut issues, &mut diagnostics)?;
        let (notification_settings, _) =
            read_notification_settings(target, &mut issues, &mut diagnostics)?;
        let (admin_components, _) = read_device_admins(target, &mut issues, &mut diagnostics)?;
        let (vpn_setting, _) = read_vpn_setting(target, &mut issues, &mut diagnostics)?;
        let (battery_exemptions, _) =
            read_battery_exemptions(target, &mut issues, &mut diagnostics)?;
        let context = PermissionProfileContext {
            accessibility_settings,
            notification_settings,
            admin_components,
            vpn_setting,
            battery_exemptions,
            issues,
            diagnostics,
        };
        let size = permission_profile_context_size(&context);
        if size <= MAX_PERMISSION_CONTEXT_CACHE_BYTES {
            *self
                .permission_context_cache
                .lock()
                .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))? =
                Some(CachedPermissionContext {
                    key: key.clone(),
                    value: context.clone(),
                    expires_at: now + PERMISSION_CONTEXT_CACHE_TTL,
                    size,
                });
        }
        Ok(context)
    }

    fn estimate_metadata_transfer_inner(
        &self,
        user_id: AndroidUserId,
        package_id: &str,
        locale: &str,
        cancellation: &CancellationToken,
    ) -> Result<usize, DeviceError> {
        let operation_cancellation = cancellation.with_timeout(Duration::from_secs(45));
        let cancellation = &operation_cancellation;
        if !valid_package_id(package_id) {
            return Err(DeviceError::new(DeviceErrorCode::InvalidPackageId));
        }
        if !valid_requested_locale(locale) {
            return Err(DeviceError::new(DeviceErrorCode::MalformedResponse));
        }
        let (session, serial, transport_id, executable) =
            self.selected_inventory_target(cancellation)?;
        let users =
            self.read_users_for_target(&executable.path, &serial, &transport_id, cancellation)?;
        if !users.iter().any(|user| user.id == user_id) {
            return Err(DeviceError::new(DeviceErrorCode::UserNotAvailable));
        }
        let identity = self.cached_package_identity(&session, user_id, package_id)?;
        let cache_key = MetadataCacheKey {
            inventory: InventorySnapshotKey {
                device_id: session.device_id.raw(),
                revision: session.revision,
                user_id: user_id.raw(),
            },
            package_id: package_id.to_owned(),
            identity,
        };
        if self.cached_metadata(&cache_key)?.is_some() {
            self.verify_inventory_session(
                &executable.path,
                &session,
                &serial,
                &transport_id,
                cancellation,
            )?;
            return Ok(0);
        }

        let paths_operation = AdbOperation::ResolveApkPaths {
            serial: serial.as_str(),
            transport_id: transport_id.as_str(),
            user_id: user_id.raw(),
            package_id,
        };
        let paths_output = self
            .executor
            .run(&executable.path, paths_operation, cancellation)?;
        if !paths_output.success {
            return Err(
                DeviceError::new(DeviceErrorCode::ApkNotAccessible).with_output_details(
                    DeviceOperationKind::ResolveApkPaths,
                    paths_output.stdout.len(),
                    paths_operation.max_output_bytes(),
                    DeviceOutputStream::Stdout,
                ),
            );
        }
        let paths = parse_apk_paths(&paths_output.stdout).map_err(|error| {
            error.with_output_details(
                DeviceOperationKind::ResolveApkPaths,
                paths_output.stdout.len(),
                paths_operation.max_output_bytes(),
                DeviceOutputStream::Stdout,
            )
        })?;
        let selected_paths = metadata_paths_for_locale(&paths, locale);
        let selected_paths = selected_paths.into_iter().cloned().collect::<Vec<_>>();
        let size_operation = AdbOperation::EstimateApkSizes {
            serial: serial.as_str(),
            transport_id: transport_id.as_str(),
            paths: &selected_paths,
        };
        let sizes_output = self
            .executor
            .run(&executable.path, size_operation, cancellation)?;
        if !sizes_output.success {
            return Err(
                DeviceError::new(DeviceErrorCode::ApkNotAccessible).with_output_details(
                    DeviceOperationKind::EstimateApkSize,
                    sizes_output.stdout.len(),
                    size_operation.max_output_bytes(),
                    DeviceOutputStream::Stdout,
                ),
            );
        }
        let estimated_bytes =
            parse_apk_sizes(&sizes_output.stdout, selected_paths.len()).map_err(|error| {
                error.with_output_details(
                    DeviceOperationKind::EstimateApkSize,
                    sizes_output.stdout.len(),
                    size_operation.max_output_bytes(),
                    DeviceOutputStream::Stdout,
                )
            })?;
        self.verify_inventory_session(
            &executable.path,
            &session,
            &serial,
            &transport_id,
            cancellation,
        )?;
        Ok(estimated_bytes)
    }

    fn read_metadata_inner(
        &self,
        user_id: AndroidUserId,
        package_id: &str,
        locale: &str,
        transfer_limit: usize,
        staging_limit: usize,
        cancellation: &CancellationToken,
    ) -> Result<ApplicationApkMetadata, DeviceError> {
        let operation_cancellation = cancellation.with_timeout(APK_METADATA_TIMEOUT);
        let cancellation = &operation_cancellation;
        if !valid_package_id(package_id) {
            return Err(DeviceError::new(DeviceErrorCode::InvalidPackageId));
        }
        if !valid_requested_locale(locale) {
            return Err(DeviceError::new(DeviceErrorCode::MalformedResponse));
        }
        let (session, serial, transport_id, executable) =
            self.selected_inventory_target(cancellation)?;
        let users =
            self.read_users_for_target(&executable.path, &serial, &transport_id, cancellation)?;
        if !users.iter().any(|user| user.id == user_id) {
            return Err(DeviceError::new(DeviceErrorCode::UserNotAvailable));
        }
        let identity = self.cached_package_identity(&session, user_id, package_id)?;
        let inventory_key = InventorySnapshotKey {
            device_id: session.device_id.raw(),
            revision: session.revision,
            user_id: user_id.raw(),
        };
        let cache_key = MetadataCacheKey {
            inventory: inventory_key,
            package_id: package_id.to_owned(),
            identity,
        };
        if let Some(mut cached) = self.cached_metadata(&cache_key)? {
            cached.selected_locale =
                select_label_locale(&cached.labels, locale).unwrap_or_else(|| locale.to_owned());
            cached.transferred_bytes = 0;
            cached.peak_staging_bytes = 0;
            self.verify_inventory_session(
                &executable.path,
                &session,
                &serial,
                &transport_id,
                cancellation,
            )?;
            return Ok(cached);
        }

        let paths_operation = AdbOperation::ResolveApkPaths {
            serial: serial.as_str(),
            transport_id: transport_id.as_str(),
            user_id: user_id.raw(),
            package_id,
        };
        let paths_output = self
            .executor
            .run(&executable.path, paths_operation, cancellation)?;
        if !paths_output.success {
            return Err(DeviceError::new(DeviceErrorCode::ApkNotAccessible));
        }
        let paths = parse_apk_paths(&paths_output.stdout).map_err(|error| {
            error.with_output_details(
                DeviceOperationKind::ResolveApkPaths,
                paths_output.stdout.len(),
                paths_operation.max_output_bytes(),
                DeviceOutputStream::Stdout,
            )
        })?;
        let mut labels = HashMap::<String, LocalizedApplicationLabel>::new();
        let mut base_manifest = None;
        let mut icon = ApplicationIconMetadata {
            state: ApplicationIconState::Missing,
            adaptive: false,
            data_url: None,
        };
        let mut signing_certificates = Observation::Unknown;
        let mut base_fingerprints = None;
        let mut split_names = split_names_from_paths(&paths);
        let mut metadata_warnings = Vec::new();
        let mut transferred_bytes = 0usize;
        let mut peak_staging_bytes = 0usize;

        let selected_paths = metadata_paths_for_locale(&paths, locale);
        for (index, path) in selected_paths.iter().enumerate() {
            if cancellation.is_cancelled() {
                return Err(cancellation_error(cancellation));
            }
            if index > 0 && has_label_for_locale(&labels, locale) {
                break;
            }
            let remaining_limit =
                remaining_apk_transfer_limit(transferred_bytes, transfer_limit)?.min(staging_limit);
            let staged_apk = StagedApk::create()?;
            let apk_output = self
                .executor
                .run_to_file(
                    &executable.path,
                    AdbOperation::ReadApk {
                        serial: serial.as_str(),
                        transport_id: transport_id.as_str(),
                        path,
                    },
                    staged_apk.path(),
                    remaining_limit,
                    cancellation,
                )
                .map_err(|error| {
                    let mapped = map_apk_transfer_limit(error);
                    if mapped.code == DeviceErrorCode::ApkLimitExceeded
                        && mapped.operation == Some(DeviceOperationKind::ReadApk)
                        && let Some(observed) = mapped.observed_bytes
                    {
                        let total_observed = transferred_bytes.saturating_add(observed);
                        return DeviceError::new(DeviceErrorCode::ApkLimitExceeded)
                            .with_output_details(
                                DeviceOperationKind::ReadApk,
                                total_observed,
                                transfer_limit.min(MAX_APK_TRANSFER_BYTES),
                                DeviceOutputStream::Stdout,
                            )
                            .with_transfer_details(
                                total_observed,
                                peak_staging_bytes.max(observed.saturating_sub(1)),
                            );
                    }
                    let staged_bytes = std::fs::metadata(staged_apk.path())
                        .ok()
                        .and_then(|metadata| usize::try_from(metadata.len()).ok())
                        .unwrap_or_default();
                    let current_bytes = mapped.observed_bytes.unwrap_or(staged_bytes);
                    mapped.with_transfer_details(
                        transferred_bytes.saturating_add(current_bytes),
                        peak_staging_bytes.max(staged_bytes),
                    )
                })?;
            if !apk_output.success {
                return Err(DeviceError::new(DeviceErrorCode::ApkNotAccessible)
                    .with_transfer_details(
                        transferred_bytes.saturating_add(apk_output.observed_bytes),
                        peak_staging_bytes.max(apk_output.observed_bytes),
                    ));
            }
            if apk_output.observed_bytes > crate::process::MAX_APK_OUTPUT {
                return Err(DeviceError::new(DeviceErrorCode::ApkLimitExceeded)
                    .with_transfer_details(
                        transferred_bytes.saturating_add(apk_output.observed_bytes),
                        peak_staging_bytes.max(apk_output.observed_bytes),
                    ));
            }
            transferred_bytes = match next_apk_transfer_total(
                transferred_bytes,
                apk_output.observed_bytes,
                transfer_limit,
            ) {
                Ok(total) => total,
                Err(error) => {
                    return Err(error.with_transfer_details(
                        transferred_bytes.saturating_add(apk_output.observed_bytes),
                        peak_staging_bytes.max(apk_output.observed_bytes),
                    ));
                }
            };
            peak_staging_bytes = peak_staging_bytes.max(apk_output.observed_bytes);
            let analysis = match self.apk_analyzer.analyze_apk_file(
                staged_apk.path(),
                package_id,
                cancellation,
            ) {
                Ok(analysis) => analysis,
                Err(error) => {
                    return Err(error.with_transfer_details(transferred_bytes, peak_staging_bytes));
                }
            };
            if cancellation.is_cancelled() {
                return Err(cancellation_error(cancellation)
                    .with_transfer_details(transferred_bytes, peak_staging_bytes));
            }
            if index == 0 {
                base_manifest = Some(analysis.manifest.clone());
                signing_certificates = analysis.signing_certificates.clone();
                base_fingerprints = signer_fingerprints(&analysis.signing_certificates);
            } else {
                split_names.extend(analysis.manifest.split_names.iter().cloned());
                if let (Some(expected), Some(actual)) = (
                    base_fingerprints.as_ref(),
                    signer_fingerprints(&analysis.signing_certificates),
                ) && expected != &actual
                {
                    signing_certificates = Observation::Unknown;
                }
            }
            for label in analysis.labels {
                labels.entry(label.locale.clone()).or_insert(label);
            }
            metadata_warnings.extend(analysis.warnings);
            if matches!(
                analysis.icon.state,
                ApplicationIconState::Available | ApplicationIconState::FullyTransparent
            ) || (matches!(
                icon.state,
                ApplicationIconState::Missing
                    | ApplicationIconState::Unknown
                    | ApplicationIconState::Unsupported
            ) && matches!(
                analysis.icon.state,
                ApplicationIconState::Unavailable
                    | ApplicationIconState::Unknown
                    | ApplicationIconState::Unsupported
            )) {
                icon = analysis.icon;
            }
        }
        self.verify_inventory_session(
            &executable.path,
            &session,
            &serial,
            &transport_id,
            cancellation,
        )?;

        let mut manifest =
            base_manifest.ok_or_else(|| DeviceError::new(DeviceErrorCode::ApkMalformed))?;
        if let (Some(expected), Observation::Available(actual)) =
            (cache_key.identity.version_code, &manifest.version_code)
            && expected != *actual
        {
            return Err(DeviceError::new(DeviceErrorCode::ApplicationInventoryStale));
        }
        split_names.sort();
        split_names.dedup();
        manifest.split_names = split_names;
        let mut labels = labels.into_values().collect::<Vec<_>>();
        labels.sort_by(|left, right| left.locale.cmp(&right.locale));
        let selected_locale =
            select_label_locale(&labels, locale).unwrap_or_else(|| locale.to_owned());
        let metadata = ApplicationApkMetadata {
            device_id: session.device_id,
            session_revision: session.revision,
            user_id,
            package_id: package_id.to_owned(),
            selected_locale,
            labels,
            icon,
            manifest,
            signing_certificates,
            transferred_bytes,
            peak_staging_bytes,
            warnings: metadata_warnings,
        };
        self.cache_metadata(cache_key, metadata.clone())?;
        Ok(metadata)
    }
}

fn permission_profile_context_size(context: &PermissionProfileContext) -> usize {
    fn strings_size(observation: &Observation<Vec<String>>) -> usize {
        match observation {
            Observation::Available(values) => values
                .iter()
                .fold(0usize, |total, value| total.saturating_add(value.len())),
            _ => 0,
        }
    }

    strings_size(&context.accessibility_settings)
        .saturating_add(strings_size(&context.notification_settings))
        .saturating_add(strings_size(&context.admin_components))
        .saturating_add(match &context.vpn_setting {
            Observation::Available(Some(value)) => value.len(),
            _ => 0,
        })
        .saturating_add(strings_size(&context.battery_exemptions))
        .saturating_add(context.issues.len() * std::mem::size_of::<PermissionIssue>())
        .saturating_add(
            context.diagnostics.len() * std::mem::size_of::<PermissionProbeDiagnostic>(),
        )
}

fn requested_grants_are_known(permissions: &Observation<Vec<ApplicationPermission>>) -> bool {
    let Observation::Available(permissions) = permissions else {
        return false;
    };
    permissions.iter().all(|permission| {
        permission.request_state != PermissionRequestState::Requested
            || matches!(
                permission.grant_state,
                PermissionGrantState::Granted | PermissionGrantState::Denied
            )
    })
}

#[cfg(test)]
mod permission_completeness_tests {
    use sairtrace_core::{
        application::Observation,
        permission::{ApplicationPermission, PermissionGrantState, PermissionRequestState},
    };

    use super::requested_grants_are_known;

    #[test]
    fn requested_permission_with_unknown_grant_makes_coverage_incomplete() {
        let permission = |grant_state| ApplicationPermission {
            identifier: "android.permission.READ_CONTACTS".to_owned(),
            request_state: PermissionRequestState::Requested,
            grant_state,
            evidence: Vec::new(),
        };
        assert!(!requested_grants_are_known(&Observation::Available(vec![
            permission(PermissionGrantState::Unknown)
        ])));
        assert!(requested_grants_are_known(&Observation::Available(vec![
            permission(PermissionGrantState::Granted)
        ])));
        assert!(requested_grants_are_known(&Observation::Available(vec![
            permission(PermissionGrantState::Denied)
        ])));
        assert!(!requested_grants_are_known(&Observation::Unavailable));
    }
}

#[derive(Clone, Copy)]
struct OptionalOutputContext {
    operation: DeviceOperationKind,
    stage: DeviceOperationStage,
    stdout_limit: usize,
    stderr_limit: usize,
}

fn parse_optional_output<T>(
    output: Result<crate::process::ProcessOutput, DeviceError>,
    parse: impl FnOnce(&[u8], AndroidUserId) -> Result<T, DeviceError>,
    user_id: AndroidUserId,
    cancellation: &CancellationToken,
    context: OptionalOutputContext,
) -> Result<(Option<T>, Option<DeviceError>), DeviceError> {
    if cancellation.is_cancelled() {
        return Err(cancellation_error(cancellation));
    }
    match output {
        Ok(output) if output.success => match parse(&output.stdout, user_id) {
            Ok(value) => Ok((Some(value), None)),
            Err(error) => Ok((
                None,
                Some(
                    error
                        .with_output_details(
                            context.operation,
                            output.stdout.len(),
                            context.stdout_limit,
                            DeviceOutputStream::Stdout,
                        )
                        .with_stage(context.stage),
                ),
            )),
        },
        Ok(output) => Ok((
            None,
            Some(command_failure_error(
                &output,
                context.operation,
                context.stage,
                context.stdout_limit,
                context.stderr_limit,
            )),
        )),
        Err(error)
            if matches!(
                error.code,
                DeviceErrorCode::AdbCommandFailed
                    | DeviceErrorCode::UnsupportedCommand
                    | DeviceErrorCode::TimedOut
                    | DeviceErrorCode::OutputLimitExceeded
                    | DeviceErrorCode::MalformedResponse
                    | DeviceErrorCode::InventoryLimitExceeded
            ) =>
        {
            Ok((
                None,
                Some(
                    error
                        .with_operation(context.operation)
                        .with_stage(context.stage),
                ),
            ))
        }
        Err(error) => Err(error),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProbeStatus {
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

struct PermissionProbeResults {
    package_data: Option<ParsedPackagePermissions>,
    package_status: ProbeStatus,
    permissions: Observation<Vec<ApplicationPermission>>,
    app_ops: Observation<Vec<ApplicationAppOp>>,
    accessibility_settings: Observation<Vec<String>>,
    notification_settings: Observation<Vec<String>>,
    admin_components: Observation<Vec<String>>,
    vpn_setting: Observation<Option<String>>,
    battery_exemptions: Observation<Vec<String>>,
}

fn run_permission_probe(
    target: &PermissionProbeTarget<'_>,
    operation: AdbOperation<'_>,
    operation_kind: PermissionProbeOperation,
    diagnostics: &mut Vec<PermissionProbeDiagnostic>,
) -> Result<(Observation<Vec<u8>>, ProbeStatus), DeviceError> {
    if target.cancellation.is_cancelled() {
        return Err(cancellation_error(target.cancellation));
    }
    let max_output_bytes = operation.max_output_bytes();
    match target
        .executor
        .run(target.executable, operation, target.cancellation)
    {
        Ok(output) if output.success => {
            let response_bytes = output.stdout.len();
            push_permission_diagnostic(
                diagnostics,
                operation_kind,
                ProbeStatus::Available,
                Some(response_bytes),
                max_output_bytes,
                0,
                0,
            );
            Ok((
                Observation::Available(output.stdout),
                ProbeStatus::Available,
            ))
        }
        Ok(output) => {
            let response_bytes = output.stdout.len();
            let diagnostic = output
                .stdout
                .iter()
                .chain(output.stderr.iter())
                .copied()
                .map(|byte| byte.to_ascii_lowercase())
                .collect::<Vec<_>>();
            let text = String::from_utf8_lossy(&diagnostic);
            if [
                "unknown command",
                "unknown subcommand",
                "unsupported command",
                "no such command",
                "can't find service",
                "cannot find service",
                "not supported",
            ]
            .iter()
            .any(|marker| text.contains(marker))
            {
                push_permission_diagnostic(
                    diagnostics,
                    operation_kind,
                    ProbeStatus::Unsupported,
                    Some(response_bytes),
                    max_output_bytes,
                    0,
                    0,
                );
                Ok((Observation::Unsupported, ProbeStatus::Unsupported))
            } else {
                push_permission_diagnostic(
                    diagnostics,
                    operation_kind,
                    ProbeStatus::Unavailable,
                    Some(response_bytes),
                    max_output_bytes,
                    0,
                    0,
                );
                Ok((Observation::Unavailable, ProbeStatus::Unavailable))
            }
        }
        Err(error) if error.code == DeviceErrorCode::Cancelled => Err(error),
        Err(error) if error.code == DeviceErrorCode::TimedOut => {
            push_permission_diagnostic(
                diagnostics,
                operation_kind,
                ProbeStatus::TimedOut,
                None,
                max_output_bytes,
                0,
                0,
            );
            Ok((Observation::Unavailable, ProbeStatus::TimedOut))
        }
        Err(error) if error.code == DeviceErrorCode::OutputLimitExceeded => {
            push_permission_diagnostic(
                diagnostics,
                operation_kind,
                ProbeStatus::ResponseLimitExceeded,
                None,
                max_output_bytes,
                0,
                0,
            );
            Ok((Observation::Unavailable, ProbeStatus::ResponseLimitExceeded))
        }
        Err(error) if error.code == DeviceErrorCode::AdbCommandFailed => {
            push_permission_diagnostic(
                diagnostics,
                operation_kind,
                ProbeStatus::Unavailable,
                None,
                max_output_bytes,
                0,
                0,
            );
            Ok((Observation::Unavailable, ProbeStatus::Unavailable))
        }
        Err(error) => Err(error),
    }
}

fn push_permission_diagnostic(
    diagnostics: &mut Vec<PermissionProbeDiagnostic>,
    operation: PermissionProbeOperation,
    status: ProbeStatus,
    response_bytes: Option<usize>,
    max_output_bytes: usize,
    malformed_rows: usize,
    ambiguous_rows: usize,
) {
    diagnostics.push(PermissionProbeDiagnostic {
        operation,
        outcome: permission_probe_outcome(status),
        response_bytes,
        max_output_bytes,
        malformed_rows,
        ambiguous_rows,
    });
}

fn set_last_permission_diagnostic(
    diagnostics: &mut [PermissionProbeDiagnostic],
    status: ProbeStatus,
    response_bytes: Option<usize>,
    malformed_rows: usize,
    ambiguous_rows: usize,
) {
    if let Some(diagnostic) = diagnostics.last_mut() {
        diagnostic.outcome = permission_probe_outcome(status);
        diagnostic.response_bytes = response_bytes;
        diagnostic.malformed_rows = malformed_rows;
        diagnostic.ambiguous_rows = ambiguous_rows;
    }
}

fn permission_probe_outcome(status: ProbeStatus) -> PermissionProbeOutcome {
    match status {
        ProbeStatus::Available => PermissionProbeOutcome::Available,
        ProbeStatus::PartiallyParsed => PermissionProbeOutcome::PartiallyParsed,
        ProbeStatus::Unavailable => PermissionProbeOutcome::Unavailable,
        ProbeStatus::Unsupported => PermissionProbeOutcome::Unsupported,
        ProbeStatus::UnsupportedFormat => PermissionProbeOutcome::UnsupportedFormat,
        ProbeStatus::Malformed => PermissionProbeOutcome::Malformed,
        ProbeStatus::ResponseLimitExceeded => PermissionProbeOutcome::ResponseLimitExceeded,
        ProbeStatus::ResultLimitExceeded => PermissionProbeOutcome::ResultLimitExceeded,
        ProbeStatus::TimedOut => PermissionProbeOutcome::TimedOut,
    }
}

fn read_and_parse_permission_probe<T>(
    target: &PermissionProbeTarget<'_>,
    operation: AdbOperation<'_>,
    operation_kind: PermissionProbeOperation,
    diagnostics: &mut Vec<PermissionProbeDiagnostic>,
    parse: impl FnOnce(&[u8]) -> Result<T, DeviceError>,
) -> Result<(Observation<T>, ProbeStatus), DeviceError> {
    let (bytes, status) = run_permission_probe(target, operation, operation_kind, diagnostics)?;
    let Observation::Available(bytes) = bytes else {
        return Ok((
            match status {
                ProbeStatus::Unsupported => Observation::Unsupported,
                ProbeStatus::UnsupportedFormat => Observation::Unsupported,
                ProbeStatus::Malformed => Observation::Unknown,
                _ => Observation::Unavailable,
            },
            status,
        ));
    };
    match parse(&bytes) {
        Ok(value) => Ok((Observation::Available(value), ProbeStatus::Available)),
        Err(error) if error.code == DeviceErrorCode::OutputLimitExceeded => {
            set_last_permission_diagnostic(
                diagnostics,
                ProbeStatus::ResultLimitExceeded,
                Some(bytes.len()),
                0,
                0,
            );
            Ok((Observation::Unavailable, ProbeStatus::ResultLimitExceeded))
        }
        Err(error) if error.code == DeviceErrorCode::UnsupportedResponseFormat => {
            set_last_permission_diagnostic(
                diagnostics,
                ProbeStatus::UnsupportedFormat,
                Some(bytes.len()),
                0,
                0,
            );
            Ok((Observation::Unsupported, ProbeStatus::UnsupportedFormat))
        }
        Err(error) if error.code == DeviceErrorCode::MalformedResponse => {
            set_last_permission_diagnostic(
                diagnostics,
                ProbeStatus::Malformed,
                Some(bytes.len()),
                0,
                0,
            );
            Ok((Observation::Unknown, ProbeStatus::Malformed))
        }
        Err(error) => Err(error),
    }
}

fn read_package_permission_data(
    target: &PermissionProbeTarget<'_>,
    package_id: &str,
    issues: &mut Vec<PermissionIssue>,
    diagnostics: &mut Vec<PermissionProbeDiagnostic>,
) -> Result<PackagePermissionRead, DeviceError> {
    let (parsed, mut status) = read_and_parse_permission_probe(
        target,
        AdbOperation::DumpApplicationPermissions {
            serial: target.serial,
            transport_id: target.transport_id,
            package_id,
        },
        PermissionProbeOperation::PackagePermissionDump,
        diagnostics,
        |bytes| parse_package_permissions(bytes, package_id, target.user_id),
    )?;
    match parsed {
        Observation::Available(data) => {
            if !data.runtime_permissions_observed {
                status = ProbeStatus::PartiallyParsed;
                if let Some(diagnostic) = diagnostics.last_mut() {
                    diagnostic.outcome = PermissionProbeOutcome::PartiallyParsed;
                }
                add_issue(issues, PermissionIssue::RuntimePermissionDataUnavailable);
            }
            record_probe_issue(
                issues,
                status,
                PermissionIssue::PackagePermissionDataUnavailable,
                PermissionIssue::PackagePermissionDataMalformed,
            );
            let permissions = Observation::Available(data.permissions.clone());
            Ok((Some(data), permissions, status))
        }
        Observation::Unavailable => {
            record_probe_issue(
                issues,
                status,
                PermissionIssue::PackagePermissionDataUnavailable,
                PermissionIssue::PackagePermissionDataMalformed,
            );
            Ok((None, Observation::Unavailable, status))
        }
        Observation::Unsupported => {
            record_probe_issue(
                issues,
                status,
                PermissionIssue::PackagePermissionDataUnavailable,
                PermissionIssue::PackagePermissionDataMalformed,
            );
            Ok((None, Observation::Unsupported, status))
        }
        Observation::Unknown => {
            record_probe_issue(
                issues,
                status,
                PermissionIssue::PackagePermissionDataUnavailable,
                PermissionIssue::PackagePermissionDataMalformed,
            );
            Ok((None, Observation::Unknown, status))
        }
    }
}

fn read_application_app_ops(
    target: &PermissionProbeTarget<'_>,
    package_id: &str,
    issues: &mut Vec<PermissionIssue>,
    diagnostics: &mut Vec<PermissionProbeDiagnostic>,
) -> Result<(Observation<Vec<ApplicationAppOp>>, ProbeStatus), DeviceError> {
    let (bytes, mut status) = run_permission_probe(
        target,
        AdbOperation::ReadApplicationAppOps {
            serial: target.serial,
            transport_id: target.transport_id,
            user_id: target.user_id.raw(),
            package_id,
        },
        PermissionProbeOperation::AppOpsQuery,
        diagnostics,
    )?;
    let app_ops = match bytes {
        Observation::Available(bytes) => match parse_app_ops(&bytes) {
            Ok(parsed) => {
                if parsed.malformed_rows > 0 || parsed.ambiguous_rows > 0 {
                    status = ProbeStatus::PartiallyParsed;
                    set_last_permission_diagnostic(
                        diagnostics,
                        status,
                        Some(bytes.len()),
                        parsed.malformed_rows,
                        parsed.ambiguous_rows,
                    );
                    if parsed.malformed_rows > 0 {
                        add_issue(issues, PermissionIssue::AppOpsMalformed);
                    }
                    if parsed.ambiguous_rows > 0 {
                        add_issue(issues, PermissionIssue::AppOpsAmbiguousRows);
                    }
                }
                Observation::Available(parsed.operations)
            }
            Err(error) if error.code == DeviceErrorCode::OutputLimitExceeded => {
                status = ProbeStatus::ResultLimitExceeded;
                set_last_permission_diagnostic(diagnostics, status, Some(bytes.len()), 0, 0);
                Observation::Unavailable
            }
            Err(error) if error.code == DeviceErrorCode::UnsupportedResponseFormat => {
                status = ProbeStatus::UnsupportedFormat;
                set_last_permission_diagnostic(diagnostics, status, Some(bytes.len()), 0, 0);
                Observation::Unsupported
            }
            Err(error) if error.code == DeviceErrorCode::MalformedResponse => {
                status = ProbeStatus::Malformed;
                set_last_permission_diagnostic(
                    diagnostics,
                    status,
                    Some(bytes.len()),
                    error.malformed_rows,
                    0,
                );
                Observation::Unknown
            }
            Err(error) => return Err(DeviceError::new(error.code)),
        },
        Observation::Unsupported => Observation::Unsupported,
        Observation::Unavailable => Observation::Unavailable,
        Observation::Unknown => Observation::Unknown,
    };
    record_probe_issue(
        issues,
        status,
        PermissionIssue::AppOpsUnavailable,
        PermissionIssue::AppOpsMalformed,
    );
    if status == ProbeStatus::Unsupported {
        add_issue(issues, PermissionIssue::AppOpsUnsupported);
    }
    Ok((app_ops, status))
}

fn read_accessibility_settings(
    target: &PermissionProbeTarget<'_>,
    issues: &mut Vec<PermissionIssue>,
    diagnostics: &mut Vec<PermissionProbeDiagnostic>,
) -> Result<(Observation<Vec<String>>, ProbeStatus), DeviceError> {
    let (value, status) = read_and_parse_permission_probe(
        target,
        AdbOperation::ReadSecureSetting {
            serial: target.serial,
            transport_id: target.transport_id,
            user_id: target.user_id.raw(),
            key: SecureSettingKey::EnabledAccessibilityServices,
        },
        PermissionProbeOperation::AccessibilitySetting,
        diagnostics,
        parse_enabled_components,
    )?;
    record_probe_issue(
        issues,
        status,
        PermissionIssue::AccessibilitySettingsUnavailable,
        PermissionIssue::AccessibilitySettingsMalformed,
    );
    Ok((value, status))
}

fn read_notification_settings(
    target: &PermissionProbeTarget<'_>,
    issues: &mut Vec<PermissionIssue>,
    diagnostics: &mut Vec<PermissionProbeDiagnostic>,
) -> Result<(Observation<Vec<String>>, ProbeStatus), DeviceError> {
    let (value, status) = read_and_parse_permission_probe(
        target,
        AdbOperation::ReadSecureSetting {
            serial: target.serial,
            transport_id: target.transport_id,
            user_id: target.user_id.raw(),
            key: SecureSettingKey::EnabledNotificationListeners,
        },
        PermissionProbeOperation::NotificationListenerSetting,
        diagnostics,
        parse_enabled_components,
    )?;
    record_probe_issue(
        issues,
        status,
        PermissionIssue::NotificationListenerSettingsUnavailable,
        PermissionIssue::NotificationListenerSettingsMalformed,
    );
    Ok((value, status))
}

fn read_device_admins(
    target: &PermissionProbeTarget<'_>,
    issues: &mut Vec<PermissionIssue>,
    diagnostics: &mut Vec<PermissionProbeDiagnostic>,
) -> Result<(Observation<Vec<String>>, ProbeStatus), DeviceError> {
    let (value, status) = read_and_parse_permission_probe(
        target,
        AdbOperation::DumpDevicePolicy {
            serial: target.serial,
            transport_id: target.transport_id,
        },
        PermissionProbeOperation::DevicePolicyDump,
        diagnostics,
        |bytes| parse_device_admin_components(bytes, target.user_id),
    )?;
    record_probe_issue(
        issues,
        status,
        PermissionIssue::DevicePolicyDataUnavailable,
        PermissionIssue::DevicePolicyDataMalformed,
    );
    Ok((value, status))
}

fn read_vpn_setting(
    target: &PermissionProbeTarget<'_>,
    issues: &mut Vec<PermissionIssue>,
    diagnostics: &mut Vec<PermissionProbeDiagnostic>,
) -> Result<(Observation<Option<String>>, ProbeStatus), DeviceError> {
    let (value, status) = read_and_parse_permission_probe(
        target,
        AdbOperation::ReadSecureSetting {
            serial: target.serial,
            transport_id: target.transport_id,
            user_id: target.user_id.raw(),
            key: SecureSettingKey::AlwaysOnVpnApp,
        },
        PermissionProbeOperation::AlwaysOnVpnSetting,
        diagnostics,
        parse_always_on_vpn_package,
    )?;
    record_probe_issue(
        issues,
        status,
        PermissionIssue::AlwaysOnVpnSettingUnavailable,
        PermissionIssue::AlwaysOnVpnSettingMalformed,
    );
    Ok((value, status))
}

fn read_battery_exemptions(
    target: &PermissionProbeTarget<'_>,
    issues: &mut Vec<PermissionIssue>,
    diagnostics: &mut Vec<PermissionProbeDiagnostic>,
) -> Result<(Observation<Vec<String>>, ProbeStatus), DeviceError> {
    let (value, status) = read_and_parse_permission_probe(
        target,
        AdbOperation::DumpDeviceIdle {
            serial: target.serial,
            transport_id: target.transport_id,
        },
        PermissionProbeOperation::DeviceIdleDump,
        diagnostics,
        parse_device_idle_exemptions,
    )?;
    record_probe_issue(
        issues,
        status,
        PermissionIssue::BatteryOptimizationDataUnavailable,
        PermissionIssue::BatteryOptimizationDataMalformed,
    );
    Ok((value, status))
}

fn record_probe_issue(
    issues: &mut Vec<PermissionIssue>,
    status: ProbeStatus,
    unavailable: PermissionIssue,
    malformed: PermissionIssue,
) {
    match status {
        ProbeStatus::Unavailable => add_issue(issues, unavailable),
        ProbeStatus::Unsupported => add_issue(issues, PermissionIssue::PlatformOutputUnsupported),
        ProbeStatus::UnsupportedFormat => {
            add_issue(issues, PermissionIssue::ResponseFormatUnsupported)
        }
        ProbeStatus::Malformed => add_issue(issues, malformed),
        ProbeStatus::ResponseLimitExceeded | ProbeStatus::ResultLimitExceeded => {
            add_issue(issues, PermissionIssue::ResponseLimitReached)
        }
        ProbeStatus::TimedOut => add_issue(issues, PermissionIssue::ProbeTimedOut),
        ProbeStatus::Available | ProbeStatus::PartiallyParsed => {}
    }
}

fn add_issue(issues: &mut Vec<PermissionIssue>, issue: PermissionIssue) {
    if !issues.contains(&issue) {
        issues.push(issue);
    }
}

fn build_special_access(
    results: &PermissionProbeResults,
    package_id: &str,
) -> Vec<SpecialAccessObservation> {
    vec![
        build_app_op_access(
            SpecialAccessKind::Overlay,
            "android.permission.SYSTEM_ALERT_WINDOW",
            "SYSTEM_ALERT_WINDOW",
            results,
        ),
        build_component_access(
            SpecialAccessKind::Accessibility,
            PermissionEvidenceSource::AccessibilitySettings,
            results
                .package_data
                .as_ref()
                .map(|data| &data.accessibility_components),
            results.package_status,
            &results.accessibility_settings,
            package_id,
        ),
        build_component_access(
            SpecialAccessKind::DeviceAdministrator,
            PermissionEvidenceSource::DevicePolicyManager,
            results
                .package_data
                .as_ref()
                .map(|data| &data.device_admin_components),
            results.package_status,
            &results.admin_components,
            package_id,
        ),
        build_component_access(
            SpecialAccessKind::NotificationListener,
            PermissionEvidenceSource::NotificationListenerSettings,
            results
                .package_data
                .as_ref()
                .map(|data| &data.notification_listener_components),
            results.package_status,
            &results.notification_settings,
            package_id,
        ),
        build_app_op_access(
            SpecialAccessKind::UsageAccess,
            "android.permission.PACKAGE_USAGE_STATS",
            "GET_USAGE_STATS",
            results,
        ),
        build_app_op_access(
            SpecialAccessKind::UnknownApplicationInstall,
            "android.permission.REQUEST_INSTALL_PACKAGES",
            "REQUEST_INSTALL_PACKAGES",
            results,
        ),
        build_vpn_access(results, package_id),
        build_battery_access(results, package_id),
    ]
}

fn build_app_op_access(
    kind: SpecialAccessKind,
    permission_id: &str,
    app_op_id: &str,
    results: &PermissionProbeResults,
) -> SpecialAccessObservation {
    let declaration = declared_permission(&results.permissions, permission_id);
    let app_op = app_op_observation(&results.app_ops, app_op_id);
    let state = special_state_from_app_op(&app_op);
    let mut evidence = vec![PermissionEvidence {
        source: PermissionEvidenceSource::PackageManagerRequestedPermissions,
        scope: PermissionEvidenceScope::Package,
    }];
    evidence.push(app_op_evidence(&results.app_ops, app_op_id));
    SpecialAccessObservation {
        kind,
        declared: declaration,
        state,
        app_op,
        declared_components: Observation::Unsupported,
        active_components: Observation::Unsupported,
        evidence,
    }
}

fn build_component_access(
    kind: SpecialAccessKind,
    source: PermissionEvidenceSource,
    declared_components: Option<&Vec<String>>,
    package_status: ProbeStatus,
    active_components: &Observation<Vec<String>>,
    package_id: &str,
) -> SpecialAccessObservation {
    let declared_components = match declared_components {
        Some(components) if !components.is_empty() => Observation::Available(components.clone()),
        _ => package_status_observation(package_status),
    };
    let declared = match &declared_components {
        Observation::Available(components) if !components.is_empty() => {
            Observation::Available(true)
        }
        Observation::Available(_) => Observation::Unknown,
        Observation::Unavailable => Observation::Unavailable,
        Observation::Unsupported => Observation::Unsupported,
        Observation::Unknown => Observation::Unknown,
    };
    let active_for_package = filter_components(active_components, package_id);
    let state = match &active_for_package {
        Observation::Available(components) => Observation::Available(if components.is_empty() {
            SpecialAccessState::NotEnabled
        } else {
            SpecialAccessState::Enabled
        }),
        Observation::Unavailable => Observation::Unavailable,
        Observation::Unsupported => Observation::Unsupported,
        Observation::Unknown => Observation::Unknown,
    };
    let declaration_evidence = PermissionEvidence {
        source: PermissionEvidenceSource::PackageManagerPackageDump,
        scope: PermissionEvidenceScope::Package,
    };
    SpecialAccessObservation {
        kind,
        declared,
        state,
        app_op: Observation::Unsupported,
        declared_components,
        active_components: active_for_package,
        evidence: vec![
            declaration_evidence,
            PermissionEvidence {
                source,
                scope: PermissionEvidenceScope::SelectedProfile,
            },
        ],
    }
}

fn build_vpn_access(
    results: &PermissionProbeResults,
    package_id: &str,
) -> SpecialAccessObservation {
    let declared_components = match results
        .package_data
        .as_ref()
        .map(|data| &data.vpn_components)
    {
        Some(components) if !components.is_empty() => Observation::Available(components.clone()),
        _ => package_status_observation(results.package_status),
    };
    let declared = match &declared_components {
        Observation::Available(components) if !components.is_empty() => {
            Observation::Available(true)
        }
        Observation::Available(_) => Observation::Unknown,
        Observation::Unavailable => Observation::Unavailable,
        Observation::Unsupported => Observation::Unsupported,
        Observation::Unknown => Observation::Unknown,
    };
    let state = match &results.vpn_setting {
        Observation::Available(provider) => {
            Observation::Available(if provider.as_deref() == Some(package_id) {
                SpecialAccessState::Configured
            } else {
                SpecialAccessState::NotConfigured
            })
        }
        Observation::Unavailable => Observation::Unavailable,
        Observation::Unsupported => Observation::Unsupported,
        Observation::Unknown => Observation::Unknown,
    };
    SpecialAccessObservation {
        kind: SpecialAccessKind::Vpn,
        declared,
        state,
        app_op: Observation::Unsupported,
        declared_components,
        active_components: Observation::Unsupported,
        evidence: vec![
            PermissionEvidence {
                source: PermissionEvidenceSource::PackageManagerPackageDump,
                scope: PermissionEvidenceScope::Package,
            },
            PermissionEvidence {
                source: PermissionEvidenceSource::AlwaysOnVpnSettings,
                scope: PermissionEvidenceScope::SelectedProfile,
            },
        ],
    }
}

fn build_battery_access(
    results: &PermissionProbeResults,
    package_id: &str,
) -> SpecialAccessObservation {
    let state = match &results.battery_exemptions {
        Observation::Available(packages) => {
            Observation::Available(if packages.iter().any(|p| p == package_id) {
                SpecialAccessState::Exempt
            } else {
                SpecialAccessState::NotExempt
            })
        }
        Observation::Unavailable => Observation::Unavailable,
        Observation::Unsupported => Observation::Unsupported,
        Observation::Unknown => Observation::Unknown,
    };
    SpecialAccessObservation {
        kind: SpecialAccessKind::BatteryOptimizationExemption,
        declared: Observation::Unsupported,
        state,
        app_op: Observation::Unsupported,
        declared_components: Observation::Unsupported,
        active_components: Observation::Unsupported,
        evidence: vec![PermissionEvidence {
            source: PermissionEvidenceSource::DeviceIdleController,
            scope: PermissionEvidenceScope::DeviceWide,
        }],
    }
}

fn package_status_observation<T>(status: ProbeStatus) -> Observation<T> {
    match status {
        ProbeStatus::Available | ProbeStatus::PartiallyParsed | ProbeStatus::Malformed => {
            Observation::Unknown
        }
        ProbeStatus::Unsupported | ProbeStatus::UnsupportedFormat => Observation::Unsupported,
        ProbeStatus::Unavailable
        | ProbeStatus::ResponseLimitExceeded
        | ProbeStatus::ResultLimitExceeded
        | ProbeStatus::TimedOut => Observation::Unavailable,
    }
}

fn declared_permission(
    permissions: &Observation<Vec<ApplicationPermission>>,
    permission_id: &str,
) -> Observation<bool> {
    match permissions {
        Observation::Available(permissions) => permissions
            .iter()
            .find(|permission| permission.identifier == permission_id)
            .map(|permission| match permission.request_state {
                PermissionRequestState::Requested => Observation::Available(true),
                PermissionRequestState::NotRequested => Observation::Available(false),
                PermissionRequestState::Unavailable => Observation::Unavailable,
                PermissionRequestState::Unsupported => Observation::Unsupported,
                PermissionRequestState::Unknown => Observation::Unknown,
            })
            .unwrap_or(Observation::Unknown),
        Observation::Unavailable => Observation::Unavailable,
        Observation::Unsupported => Observation::Unsupported,
        Observation::Unknown => Observation::Unknown,
    }
}

fn app_op_observation(
    operations: &Observation<Vec<ApplicationAppOp>>,
    expected: &str,
) -> Observation<AppOpsMode> {
    match operations {
        Observation::Available(operations) => app_op_mode(operations, expected)
            .map(|operation| Observation::Available(operation.mode))
            .unwrap_or(Observation::Unknown),
        Observation::Unavailable => Observation::Unavailable,
        Observation::Unsupported => Observation::Unsupported,
        Observation::Unknown => Observation::Unknown,
    }
}

fn app_op_evidence(
    operations: &Observation<Vec<ApplicationAppOp>>,
    expected: &str,
) -> PermissionEvidence {
    if let Observation::Available(operations) = operations
        && let Some(operation) = app_op_mode(operations, expected)
    {
        return operation.evidence;
    }
    PermissionEvidence {
        source: PermissionEvidenceSource::AppOpsShell,
        scope: PermissionEvidenceScope::SelectedProfile,
    }
}

fn special_state_from_app_op(app_op: &Observation<AppOpsMode>) -> Observation<SpecialAccessState> {
    match app_op {
        Observation::Available(AppOpsMode::Allowed) => {
            Observation::Available(SpecialAccessState::Enabled)
        }
        Observation::Available(AppOpsMode::Ignored) => {
            Observation::Available(SpecialAccessState::NotEnabled)
        }
        Observation::Available(AppOpsMode::Errored) => {
            Observation::Available(SpecialAccessState::Denied)
        }
        Observation::Available(AppOpsMode::Default) => {
            Observation::Available(SpecialAccessState::DefaultMode)
        }
        Observation::Available(AppOpsMode::Foreground) => {
            Observation::Available(SpecialAccessState::ForegroundOnly)
        }
        Observation::Available(AppOpsMode::Ask | AppOpsMode::Unknown) => Observation::Unknown,
        Observation::Unavailable => Observation::Unavailable,
        Observation::Unsupported => Observation::Unsupported,
        Observation::Unknown => Observation::Unknown,
    }
}

fn filter_components(
    components: &Observation<Vec<String>>,
    package_id: &str,
) -> Observation<Vec<String>> {
    match components {
        Observation::Available(components) => Observation::Available(
            components
                .iter()
                .filter(|component| component.starts_with(&format!("{package_id}/")))
                .cloned()
                .collect(),
        ),
        Observation::Unavailable => Observation::Unavailable,
        Observation::Unsupported => Observation::Unsupported,
        Observation::Unknown => Observation::Unknown,
    }
}

impl ApplicationInventoryService for AdbDeviceService {
    fn list_application_users(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<ApplicationUsersSnapshot, DeviceError> {
        let _operation = self.lock_operation()?;
        let result: Result<ApplicationUsersSnapshot, DeviceError> = (|| {
            let (session, serial, transport_id, executable) =
                self.selected_inventory_target(cancellation)?;
            let users =
                self.read_users_for_target(&executable.path, &serial, &transport_id, cancellation)?;
            self.verify_inventory_session(
                &executable.path,
                &session,
                &serial,
                &transport_id,
                cancellation,
            )?;
            Ok(ApplicationUsersSnapshot {
                device_id: session.device_id,
                session_revision: session.revision,
                users,
            })
        })();
        match result {
            Ok(snapshot) => Ok(snapshot),
            Err(error) => Err(self.reconcile_selection_after_error(error)),
        }
    }

    fn read_application_inventory(
        &self,
        user_id: AndroidUserId,
        cancellation: &CancellationToken,
    ) -> Result<ApplicationInventory, DeviceError> {
        let _operation = self.lock_operation()?;
        let result = self.read_inventory_inner(user_id, cancellation);
        match result {
            Ok(inventory) => Ok(inventory),
            Err(error) => Err(self.reconcile_selection_after_error(error)),
        }
    }
}

impl ApplicationMetadataService for AdbDeviceService {
    fn read_application_metadata(
        &self,
        user_id: AndroidUserId,
        package_id: &str,
        locale: &str,
        cancellation: &CancellationToken,
    ) -> Result<ApplicationApkMetadata, DeviceError> {
        let _operation = self.lock_operation()?;
        let result = self.read_metadata_inner(
            user_id,
            package_id,
            locale,
            MAX_APK_TRANSFER_BYTES,
            crate::process::MAX_APK_OUTPUT,
            cancellation,
        );
        result.map_err(|error| self.reconcile_selection_after_error(error))
    }
}

impl ScanDataSource for AdbDeviceService {
    fn validate_selected_session(
        &self,
        expected_device_id: DeviceId,
        expected_session_revision: u64,
        cancellation: &CancellationToken,
    ) -> Result<(), DeviceError> {
        if cancellation.is_cancelled() {
            return Err(cancellation_error(cancellation));
        }
        let catalog = self
            .catalog
            .lock()
            .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?;
        let Some(session) = catalog.selected.as_ref() else {
            return Err(DeviceError::new(DeviceErrorCode::SelectionRequired));
        };
        if session.device_id != expected_device_id
            || session.revision != expected_session_revision
            || session.revision != catalog.revision
        {
            return Err(DeviceError::new(DeviceErrorCode::SelectionExpired));
        }
        if !session.operator_authorized() {
            return Err(DeviceError::new(DeviceErrorCode::AuthorizationRequired));
        }
        let Some(device) = catalog
            .devices
            .iter()
            .find(|device| device.summary.id == expected_device_id)
        else {
            return Err(DeviceError::new(DeviceErrorCode::SelectionExpired));
        };
        if device.summary.state != DeviceState::Ready {
            return Err(DeviceError::new(DeviceErrorCode::DeviceNotReady));
        }
        if !matches!(
            device.summary.transport,
            DeviceTransport::Usb | DeviceTransport::Emulator
        ) {
            return Err(DeviceError::new(DeviceErrorCode::UnsupportedTransport));
        }
        if device.transport_id.is_none() {
            return Err(DeviceError::new(
                DeviceErrorCode::SessionIdentityUnavailable,
            ));
        }
        Ok(())
    }

    fn read_inventory(
        &self,
        user_id: AndroidUserId,
        cancellation: &CancellationToken,
    ) -> Result<ApplicationInventory, DeviceError> {
        ApplicationInventoryService::read_application_inventory(self, user_id, cancellation)
    }

    fn read_permissions(
        &self,
        user_id: AndroidUserId,
        package_id: &str,
        cancellation: &CancellationToken,
    ) -> Result<ApplicationPermissionReport, DeviceError> {
        ApplicationPermissionService::read_application_permissions(
            self,
            user_id,
            package_id,
            cancellation,
        )
    }

    fn estimate_metadata_transfer_bytes(
        &self,
        user_id: AndroidUserId,
        package_id: &str,
        locale: &str,
        cancellation: &CancellationToken,
    ) -> Result<usize, DeviceError> {
        let _operation = self.lock_operation()?;
        let result =
            self.estimate_metadata_transfer_inner(user_id, package_id, locale, cancellation);
        result.map_err(|error| self.reconcile_selection_after_error(error))
    }

    fn read_metadata_with_budget(
        &self,
        user_id: AndroidUserId,
        package_id: &str,
        locale: &str,
        max_transfer_bytes: usize,
        max_staging_bytes: usize,
        cancellation: &CancellationToken,
    ) -> Result<ApplicationApkMetadata, DeviceError> {
        let _operation = self.lock_operation()?;
        let result = self.read_metadata_inner(
            user_id,
            package_id,
            locale,
            max_transfer_bytes,
            max_staging_bytes,
            cancellation,
        );
        result.map_err(|error| self.reconcile_selection_after_error(error))
    }

    fn validate_session(
        &self,
        device_id: DeviceId,
        session_revision: u64,
        user_id: AndroidUserId,
        cancellation: &CancellationToken,
    ) -> Result<(), DeviceError> {
        let snapshot = ApplicationInventoryService::list_application_users(self, cancellation)?;
        if snapshot.device_id != device_id || snapshot.session_revision != session_revision {
            return Err(DeviceError::new(DeviceErrorCode::SelectionExpired));
        }
        if !snapshot.users.iter().any(|user| user.id == user_id) {
            return Err(DeviceError::new(DeviceErrorCode::UserNotAvailable));
        }
        Ok(())
    }
}

impl ApplicationPermissionService for AdbDeviceService {
    fn read_application_permissions(
        &self,
        user_id: AndroidUserId,
        package_id: &str,
        cancellation: &CancellationToken,
    ) -> Result<ApplicationPermissionReport, DeviceError> {
        let _operation = self.lock_operation()?;
        let result = self.read_permissions_inner(user_id, package_id, cancellation);
        result.map_err(|error| self.reconcile_selection_after_error(error))
    }
}

fn parse_apk_paths(bytes: &[u8]) -> Result<Vec<String>, DeviceError> {
    let output = std::str::from_utf8(bytes)
        .map_err(|_| DeviceError::new(DeviceErrorCode::MalformedResponse))?;
    let mut paths = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let path = line
            .strip_prefix("package:")
            .ok_or_else(|| DeviceError::new(DeviceErrorCode::MalformedResponse))?;
        if !valid_remote_apk_path(path) || paths.iter().any(|existing| existing == path) {
            return Err(DeviceError::new(DeviceErrorCode::MalformedResponse));
        }
        paths.push(path.to_owned());
        if paths.len() > MAX_APK_PATHS {
            return Err(DeviceError::new(DeviceErrorCode::ApkLimitExceeded));
        }
    }
    if paths.is_empty() {
        return Err(DeviceError::new(DeviceErrorCode::ApplicationNotInInventory));
    }
    if paths.len() > 1 {
        let base_path = paths
            .first()
            .filter(|path| path.ends_with("/base.apk"))
            .ok_or_else(|| DeviceError::new(DeviceErrorCode::MalformedResponse))?;
        let base_parent = base_path.rsplit_once('/').map(|(parent, _)| parent);
        if paths.iter().skip(1).any(|path| {
            path.rsplit_once('/').map(|(parent, _)| parent) != base_parent
                || path.ends_with("/base.apk")
        }) {
            return Err(DeviceError::new(DeviceErrorCode::MalformedResponse));
        }
    }
    Ok(paths)
}

fn parse_apk_sizes(bytes: &[u8], expected_paths: usize) -> Result<usize, DeviceError> {
    if expected_paths == 0 || expected_paths > 2 {
        return Err(DeviceError::new(DeviceErrorCode::Internal));
    }
    let output = std::str::from_utf8(bytes)
        .map_err(|_| DeviceError::new(DeviceErrorCode::MalformedResponse))?;
    let lines = output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>();
    if lines.len() != expected_paths {
        return Err(DeviceError::new(DeviceErrorCode::MalformedResponse));
    }
    lines.into_iter().try_fold(0usize, |total, line| {
        if line.is_empty() || !line.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(DeviceError::new(DeviceErrorCode::MalformedResponse));
        }
        let size = line
            .parse::<usize>()
            .map_err(|_| DeviceError::new(DeviceErrorCode::MalformedResponse))?;
        if size == 0 {
            return Err(DeviceError::new(DeviceErrorCode::MalformedResponse));
        }
        total
            .checked_add(size)
            .ok_or_else(|| DeviceError::new(DeviceErrorCode::ApkLimitExceeded))
    })
}

fn split_names_from_paths(paths: &[String]) -> Vec<String> {
    let mut names = paths
        .iter()
        .skip(1)
        .filter_map(|path| path.rsplit('/').next())
        .filter_map(|filename| {
            let name = filename.strip_prefix("split_")?.strip_suffix(".apk")?;
            (!name.is_empty()
                && name.len() <= 128
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte)))
            .then(|| name.to_owned())
        })
        .collect::<Vec<_>>();
    names.sort();
    names.dedup();
    names
}

/// APK metadata is read from the base archive first. At most one locale split
/// is considered, and only when the base has no value for the requested
/// locale. Density and ABI splits are not needed for labels or certificates.
fn metadata_paths_for_locale<'a>(paths: &'a [String], locale: &str) -> Vec<&'a String> {
    let Some(base) = paths.first() else {
        return Vec::new();
    };
    let mut selected = vec![base];
    if locale.is_empty() {
        return selected;
    }
    let normalized = normalize_locale(locale);
    let language = normalized.split('-').next().unwrap_or_default();
    let mut candidates = paths
        .iter()
        .skip(1)
        .filter_map(|path| {
            let filename = path.rsplit('/').next()?.to_ascii_lowercase();
            let split_locale = filename
                .strip_prefix("split_config.")?
                .strip_suffix(".apk")?;
            let normalized_split = normalize_locale(split_locale);
            let matches = normalized_split == normalized
                || normalized_split.split('-').next() == Some(language);
            matches.then_some((normalized_split != normalized, path))
        })
        .collect::<Vec<_>>();
    candidates.sort_by_key(|(is_language_fallback, _)| *is_language_fallback);
    if let Some((_, candidate)) = candidates.into_iter().next() {
        selected.push(candidate);
    }
    selected
}

fn has_label_for_locale(labels: &HashMap<String, LocalizedApplicationLabel>, locale: &str) -> bool {
    if locale.is_empty() {
        return labels.contains_key("");
    }
    let normalized = normalize_locale(locale);
    let language = normalized.split('-').next().unwrap_or_default();
    labels.keys().any(|label_locale| {
        let label_locale = normalize_locale(label_locale);
        label_locale == normalized || label_locale.split('-').next() == Some(language)
    })
}

fn valid_remote_apk_path(path: &str) -> bool {
    const ROOTS: [&str; 12] = [
        "/mnt/expand/",
        "/data/app/",
        "/system/app/",
        "/system/priv-app/",
        "/system/framework/",
        "/product/app/",
        "/product/priv-app/",
        "/vendor/app/",
        "/vendor/priv-app/",
        "/odm/app/",
        "/system_ext/app/",
        "/system_ext/priv-app/",
    ];
    path.len() <= 1024
        && ROOTS.iter().any(|root| path.starts_with(root))
        && path.ends_with(".apk")
        && !path.contains("..")
        && !path.contains("//")
        && !path.contains('\\')
        && path
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/._=~+-".contains(&byte))
        && path.strip_prefix('/').is_some_and(|path| {
            path.split('/')
                .all(|part| !part.is_empty() && part != "." && part != "..")
        })
}

fn valid_requested_locale(locale: &str) -> bool {
    if locale.is_empty() {
        return true;
    }
    if locale.len() > 40 {
        return false;
    }
    let mut parts = locale.split(['-', '_']);
    let Some(language) = parts.next() else {
        return false;
    };
    (2..=8).contains(&language.len())
        && language.bytes().all(|byte| byte.is_ascii_alphabetic())
        && parts.all(|part| {
            !part.is_empty()
                && part.len() <= 8
                && part.bytes().all(|byte| byte.is_ascii_alphanumeric())
        })
}

fn select_label_locale(labels: &[LocalizedApplicationLabel], requested: &str) -> Option<String> {
    let normalized = normalize_locale(requested);
    labels
        .iter()
        .find(|label| normalize_locale(&label.locale) == normalized)
        .or_else(|| {
            let language = normalized.split('-').next().unwrap_or_default();
            labels
                .iter()
                .find(|label| normalize_locale(&label.locale).split('-').next() == Some(language))
        })
        .or_else(|| labels.iter().find(|label| label.locale.is_empty()))
        .or_else(|| labels.first())
        .map(|label| label.locale.clone())
}

fn normalize_locale(locale: &str) -> String {
    locale
        .replace("-r", "-")
        .replace('_', "-")
        .to_ascii_lowercase()
}

fn signer_fingerprints(
    certificates: &Observation<Vec<sairtrace_core::application::SigningCertificateMetadata>>,
) -> Option<Vec<String>> {
    let Observation::Available(certificates) = certificates else {
        return None;
    };
    let mut fingerprints = certificates
        .iter()
        .map(|certificate| certificate.sha256_fingerprint.clone())
        .collect::<Vec<_>>();
    fingerprints.sort();
    fingerprints.dedup();
    Some(fingerprints)
}

fn metadata_size(metadata: &ApplicationApkMetadata) -> usize {
    let mut size = metadata.package_id.len()
        + metadata.selected_locale.len()
        + metadata.icon.data_url.as_ref().map_or(0, String::len);
    for label in &metadata.labels {
        size = size
            .saturating_add(label.locale.len())
            .saturating_add(label.value.as_ref().map_or(0, String::len));
    }
    for split in &metadata.manifest.split_names {
        size = size.saturating_add(split.len());
    }
    size = size.saturating_add(metadata.warnings.len().saturating_mul(32));
    if let Observation::Available(certificates) = &metadata.signing_certificates {
        for certificate in certificates {
            size = size
                .saturating_add(certificate.subject.len())
                .saturating_add(certificate.issuer.len())
                .saturating_add(certificate.valid_from.len())
                .saturating_add(certificate.valid_until.len())
                .saturating_add(certificate.sha256_fingerprint.len());
        }
    }
    size
}

#[derive(Default)]
struct CatalogState {
    revision: u64,
    devices: Vec<InternalDevice>,
    selected: Option<DeviceSession>,
}

#[derive(Clone)]
struct InternalDevice {
    serial: DeviceSerial,
    transport_id: Option<TransportSessionId>,
    summary: DeviceSummary,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct DeviceSerial(String);

impl DeviceSerial {
    fn parse(value: &str) -> Result<Self, DeviceError> {
        if value.is_empty()
            || value.len() > MAX_SERIAL_BYTES
            || !value.as_bytes()[0].is_ascii_alphanumeric()
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
        {
            return Err(DeviceError::new(DeviceErrorCode::MalformedResponse));
        }
        Ok(Self(value.to_owned()))
    }

    fn as_str(&self) -> &str {
        &self.0
    }
}

struct ParsedDevice {
    serial: DeviceSerial,
    transport_id: Option<TransportSessionId>,
    state: DeviceState,
    transport: DeviceTransport,
    model_hint: Option<String>,
    product_hint: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct TransportSessionId(String);

impl TransportSessionId {
    fn parse(value: &str) -> Result<Self, DeviceError> {
        if value.is_empty()
            || value.len() > MAX_TRANSPORT_ID_BYTES
            || !value.bytes().all(|byte| byte.is_ascii_digit())
            || !value.parse::<u64>().is_ok_and(|number| number > 0)
        {
            return Err(DeviceError::new(DeviceErrorCode::MalformedResponse));
        }
        Ok(Self(value.to_owned()))
    }

    fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MetadataKey {
    Manufacturer,
    Model,
    AndroidRelease,
    ApiLevel,
}

fn summaries_equal(left: &[InternalDevice], right: &[InternalDevice]) -> bool {
    left.len() == right.len()
        && left.iter().zip(right).all(|(left, right)| {
            left.serial == right.serial
                && left.transport_id == right.transport_id
                && left.summary == right.summary
        })
}

fn device_identity_hint(serial: &DeviceSerial, id: DeviceId) -> String {
    let value = serial.as_str();
    if value.len() >= 4 {
        format!("…{}", &value[value.len() - 4..])
    } else {
        format!("session-{}", id.raw())
    }
}

fn parse_adb_version(bytes: &[u8]) -> Result<String, DeviceError> {
    let output = std::str::from_utf8(bytes)
        .map_err(|_| DeviceError::new(DeviceErrorCode::InvalidAdbExecutable))?;
    let mut lines = output.lines();
    let Some(protocol_line) = lines.next() else {
        return Err(DeviceError::new(DeviceErrorCode::InvalidAdbExecutable));
    };
    let Some(protocol_version) = protocol_line.strip_prefix("Android Debug Bridge version ") else {
        return Err(DeviceError::new(DeviceErrorCode::InvalidAdbExecutable));
    };
    let protocol_version = safe_version_token(protocol_version)
        .ok_or_else(|| DeviceError::new(DeviceErrorCode::InvalidAdbExecutable))?;
    let platform_version = lines
        .find_map(|line| line.strip_prefix("Version "))
        .and_then(safe_version_token);

    Ok(match platform_version {
        Some(version) => format!("{version} (ADB {protocol_version})"),
        None => format!("ADB {protocol_version}"),
    })
}

fn safe_version_token(value: &str) -> Option<String> {
    let token = value.split_whitespace().next()?;
    let numeric_part = token.split(['-', '+']).next()?;
    if numeric_part.is_empty()
        || !numeric_part
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
        || token.len() > 64
        || !token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-+_".contains(&byte))
    {
        return None;
    }
    Some(token.to_owned())
}

fn parse_device_list(bytes: &[u8]) -> Result<Vec<ParsedDevice>, DeviceError> {
    let output = std::str::from_utf8(bytes)
        .map_err(|_| DeviceError::new(DeviceErrorCode::MalformedResponse))?;
    let mut lines = output.lines();
    let header = lines
        .find(|line| !line.trim().is_empty())
        .ok_or_else(|| DeviceError::new(DeviceErrorCode::MalformedResponse))?;
    if header.trim_end_matches('\r') != "List of devices attached" {
        return Err(DeviceError::new(DeviceErrorCode::MalformedResponse));
    }

    let mut devices = Vec::new();
    let mut seen_serials = HashMap::new();
    let mut seen_transport_ids = HashMap::new();
    for line in lines {
        let line = line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }
        let mut tokens = line.split_whitespace();
        let serial = DeviceSerial::parse(
            tokens
                .next()
                .ok_or_else(|| DeviceError::new(DeviceErrorCode::MalformedResponse))?,
        )?;
        let state_token = tokens
            .next()
            .ok_or_else(|| DeviceError::new(DeviceErrorCode::MalformedResponse))?;
        if seen_serials.insert(serial.clone(), ()).is_some() {
            return Err(DeviceError::new(DeviceErrorCode::MalformedResponse));
        }

        let (mut model_hint, mut product_hint, mut transport_id) = (None, None, None);
        for token in tokens {
            if let Some(value) = token.strip_prefix("model:") {
                model_hint = safe_hint(value);
            } else if let Some(value) = token.strip_prefix("product:") {
                product_hint = safe_hint(value);
            } else if let Some(value) = token.strip_prefix("transport_id:") {
                if transport_id.is_some() {
                    return Err(DeviceError::new(DeviceErrorCode::MalformedResponse));
                }
                let parsed = TransportSessionId::parse(value)?;
                if seen_transport_ids.insert(parsed.clone(), ()).is_some() {
                    return Err(DeviceError::new(DeviceErrorCode::MalformedResponse));
                }
                transport_id = Some(parsed);
            }
        }

        let state = match state_token {
            "device" => DeviceState::Ready,
            "unauthorized" => DeviceState::Unauthorized,
            "offline" => DeviceState::Offline,
            _ => DeviceState::Unsupported,
        };
        let transport = if serial.as_str().starts_with("emulator-") {
            DeviceTransport::Emulator
        } else if serial.as_str().contains(':') {
            DeviceTransport::NetworkUnsupported
        } else {
            DeviceTransport::Usb
        };

        devices.push(ParsedDevice {
            serial,
            transport_id,
            state,
            transport,
            model_hint,
            product_hint,
        });
        if devices.len() > MAX_DEVICES {
            return Err(DeviceError::new(DeviceErrorCode::TooManyDevices));
        }
    }

    Ok(devices)
}

fn safe_hint(value: &str) -> Option<String> {
    if value.is_empty() || value.len() > MAX_METADATA_BYTES || value.chars().any(char::is_control) {
        return None;
    }
    let normalized = value.replace('_', " ");
    (!normalized.trim().is_empty()).then_some(normalized)
}

fn parse_metadata_value(bytes: &[u8], key: MetadataKey) -> MetadataField {
    let Ok(value) = std::str::from_utf8(bytes) else {
        return MetadataField::Unavailable(MetadataUnavailableReason::InvalidValue);
    };
    let value = value.trim_matches(['\r', '\n', ' ', '\t']);
    if value.is_empty() {
        return MetadataField::Unavailable(MetadataUnavailableReason::EmptyValue);
    }
    if value.len() > MAX_METADATA_BYTES || value.chars().any(char::is_control) {
        return MetadataField::Unavailable(MetadataUnavailableReason::InvalidValue);
    }
    if matches!(key, MetadataKey::ApiLevel)
        && (!value.bytes().all(|byte| byte.is_ascii_digit())
            || !value
                .parse::<u16>()
                .is_ok_and(|api| (1..=999).contains(&api)))
    {
        return MetadataField::Unavailable(MetadataUnavailableReason::InvalidValue);
    }
    MetadataField::Available(value.to_owned())
}

fn take_metadata(
    fields: &mut Vec<(MetadataKey, MetadataField)>,
    key: MetadataKey,
) -> Result<MetadataField, DeviceError> {
    let index = fields
        .iter()
        .position(|(field_key, _)| *field_key == key)
        .ok_or_else(|| DeviceError::new(DeviceErrorCode::Internal))?;
    Ok(fields.swap_remove(index).1)
}

#[cfg(test)]
mod apk_path_tests {
    use super::{
        MAX_APK_TRANSFER_BYTES, map_apk_transfer_limit, metadata_paths_for_locale,
        next_apk_transfer_total, parse_apk_paths, parse_apk_sizes, remaining_apk_transfer_limit,
        split_names_from_paths, valid_remote_apk_path,
    };
    use sairtrace_core::device::{
        DeviceError, DeviceErrorCode, DeviceOperationKind, DeviceOutputStream,
    };

    #[test]
    fn split_apk_paths_must_be_siblings_of_one_base_archive() {
        let paths = parse_apk_paths(
            b"package:/data/app/~~safe/com.example.app/base.apk\npackage:/data/app/~~safe/com.example.app/split_config.en.apk\npackage:/data/app/~~safe/com.example.app/split_config.arm64_v8a.apk\n",
        )
        .expect("valid base and configuration splits");
        assert_eq!(paths.len(), 3);

        assert_eq!(
            parse_apk_paths(
                b"package:/data/app/~~safe/com.example.app/base.apk\npackage:/data/app/~~other/com.example.app/split_config.en.apk\n"
            )
            .expect_err("split path from another package directory")
            .code,
            DeviceErrorCode::MalformedResponse
        );
        assert_eq!(
            parse_apk_paths(
                b"package:/data/app/~~safe/com.example.app/split_config.en.apk\npackage:/data/app/~~safe/com.example.app/base.apk\n"
            )
            .expect_err("the base APK must be first")
            .code,
            DeviceErrorCode::MalformedResponse
        );
    }

    #[test]
    fn adopted_storage_paths_are_narrowly_allowed_and_shell_metacharacters_rejected() {
        assert!(valid_remote_apk_path(
            "/mnt/expand/01234567-89ab-cdef-0123-456789abcdef/app/~~safe/com.example.app/base.apk"
        ));
        assert!(!valid_remote_apk_path(
            "/data/app/~~safe/com.example.app/base.apk;id"
        ));
    }

    #[test]
    fn apk_size_preflight_accepts_exact_bounded_numeric_responses_only() {
        assert_eq!(parse_apk_sizes(b"230592792\r\n", 1).unwrap(), 230_592_792);
        assert_eq!(parse_apk_sizes(b"120\n34\n", 2).unwrap(), 154);
        for (malformed, expected_paths) in [
            (&b""[..], 1),
            (&b"120\n"[..], 2),
            (&b"120\n34\n"[..], 1),
            (&b"120\n34\n56\n"[..], 1),
            (&b"-1\n"[..], 1),
            (&b"0\n"[..], 1),
            (&b"120 /data/app/base.apk\n"[..], 1),
            (&[0xff, 0xfe][..], 1),
        ] {
            assert_eq!(
                parse_apk_sizes(malformed, expected_paths)
                    .expect_err("unexpected stat output is rejected")
                    .code,
                DeviceErrorCode::MalformedResponse
            );
        }
        assert_eq!(
            parse_apk_sizes(b"1\n", 0)
                .expect_err("no APK paths is not a valid estimate")
                .code,
            DeviceErrorCode::Internal
        );
    }

    #[test]
    fn framework_resource_apk_path_reported_for_android_package_is_supported() {
        let paths = parse_apk_paths(b"package:/system/framework/framework-res.apk\n")
            .expect("Android framework package uses a framework APK path");
        assert_eq!(paths, ["/system/framework/framework-res.apk"]);
        assert!(!valid_remote_apk_path(
            "/system/framework/../app/untrusted.apk"
        ));
    }

    #[test]
    fn total_split_transfer_has_a_fixed_aggregate_cap() {
        const OBSERVED_CHROME_APK_SET_BYTES: usize = 251_701_469;
        const {
            assert!(OBSERVED_CHROME_APK_SET_BYTES <= MAX_APK_TRANSFER_BYTES);
        }
        assert_eq!(
            next_apk_transfer_total(MAX_APK_TRANSFER_BYTES - 10, 10, MAX_APK_TRANSFER_BYTES)
                .unwrap(),
            MAX_APK_TRANSFER_BYTES
        );
        assert_eq!(
            next_apk_transfer_total(MAX_APK_TRANSFER_BYTES - 10, 11, MAX_APK_TRANSFER_BYTES)
                .expect_err("aggregate byte cap")
                .code,
            DeviceErrorCode::ApkLimitExceeded
        );
        assert_eq!(
            remaining_apk_transfer_limit(0, MAX_APK_TRANSFER_BYTES).unwrap(),
            256 * 1024 * 1024
        );
        assert_eq!(
            remaining_apk_transfer_limit(MAX_APK_TRANSFER_BYTES - 10, MAX_APK_TRANSFER_BYTES)
                .unwrap(),
            10
        );
        assert_eq!(
            remaining_apk_transfer_limit(MAX_APK_TRANSFER_BYTES, MAX_APK_TRANSFER_BYTES)
                .expect_err("no transfer budget remains")
                .code,
            DeviceErrorCode::ApkLimitExceeded
        );
        let mapped = map_apk_transfer_limit(
            DeviceError::new(DeviceErrorCode::OutputLimitExceeded).with_output_details(
                DeviceOperationKind::ReadApk,
                11,
                10,
                DeviceOutputStream::Stdout,
            ),
        );
        assert_eq!(mapped.code, DeviceErrorCode::ApkLimitExceeded);
        assert_eq!(mapped.observed_bytes, Some(11));
        assert_eq!(mapped.limit_bytes, Some(10));
        assert_eq!(mapped.operation, Some(DeviceOperationKind::ReadApk));
    }

    #[test]
    fn metadata_selection_reads_base_and_only_the_requested_language_split() {
        let paths = parse_apk_paths(
            b"package:/data/app/~~safe/com.example.app/base.apk\npackage:/data/app/~~safe/com.example.app/split_config.en.apk\npackage:/data/app/~~safe/com.example.app/split_config.fr.apk\npackage:/data/app/~~safe/com.example.app/split_config.arm64_v8a.apk\npackage:/data/app/~~safe/com.example.app/split_config.xxhd.apk\n",
        )
        .expect("valid split paths");
        let selected = metadata_paths_for_locale(&paths, "fr-CA");
        assert_eq!(selected.len(), 2);
        assert!(selected[0].ends_with("base.apk"));
        assert!(selected[1].ends_with("split_config.fr.apk"));
        assert_eq!(
            split_names_from_paths(&paths),
            ["config.arm64_v8a", "config.en", "config.fr", "config.xxhd"]
        );
    }
}
