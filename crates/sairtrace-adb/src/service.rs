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
    ApplicationMetadataService, ApplicationUsersSnapshot, LocalizedApplicationLabel, Observation,
};
use sairtrace_core::device::{
    AdbToolStatus, CancellationToken, DeviceError, DeviceErrorCode, DeviceId, DeviceMetadata,
    DeviceService, DeviceSession, DeviceSnapshot, DeviceState, DeviceSummary, DeviceTransport,
    MetadataField, MetadataUnavailableReason,
};

use crate::{
    discovery::{AdbExecutable, SdkRoot, default_sdk_roots, locate_adb},
    inventory::{
        combine_packages, parse_launcher_packages, parse_package_dump, parse_package_list,
        parse_users, valid_package_id,
    },
    process::{AdbOperation, ProcessExecutor, SystemProcessExecutor},
};

use sairtrace_apk::{ApkAnalysis, ApkAnalyzer};

const MAX_DEVICES: usize = 64;
const MAX_SERIAL_BYTES: usize = 128;
const MAX_TRANSPORT_ID_BYTES: usize = 20;
const MAX_METADATA_BYTES: usize = 128;
const MAX_APK_PATHS: usize = 16;
const MAX_APK_TRANSFER_BYTES: usize = 128 * 1024 * 1024;
const MAX_APK_CACHE_ENTRIES: usize = 64;
const MAX_APK_CACHE_BYTES: usize = 8 * 1024 * 1024;
const APK_CACHE_TTL: Duration = Duration::from_secs(10 * 60);
const APK_METADATA_TIMEOUT: Duration = Duration::from_secs(180);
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

fn next_apk_transfer_total(current: usize, next: usize) -> Result<usize, DeviceError> {
    current
        .checked_add(next)
        .filter(|total| *total <= MAX_APK_TRANSFER_BYTES)
        .ok_or_else(|| DeviceError::new(DeviceErrorCode::ApkLimitExceeded))
}

pub struct AdbDeviceService {
    sdk_roots: Result<Vec<SdkRoot>, DeviceError>,
    executor: Arc<dyn ProcessExecutor>,
    operation_gate: Mutex<()>,
    catalog: Mutex<CatalogState>,
    inventory_snapshots: Mutex<HashMap<InventorySnapshotKey, HashMap<String, PackageIdentity>>>,
    metadata_cache: Mutex<HashMap<MetadataCacheKey, CachedMetadata>>,
    apk_analyzer: Arc<dyn ApkInspector>,
    next_device_id: AtomicU64,
}

pub(crate) trait ApkInspector: Send + Sync {
    fn analyze_apk(
        &self,
        apk: &[u8],
        expected_package_id: &str,
        cancellation: &CancellationToken,
    ) -> Result<ApkAnalysis, DeviceError>;
}

impl ApkInspector for ApkAnalyzer {
    fn analyze_apk(
        &self,
        apk: &[u8],
        expected_package_id: &str,
        cancellation: &CancellationToken,
    ) -> Result<ApkAnalysis, DeviceError> {
        ApkAnalyzer::analyze_apk(self, apk, expected_package_id, cancellation)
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
            catalog: Mutex::new(CatalogState::default()),
            inventory_snapshots: Mutex::new(HashMap::new()),
            metadata_cache: Mutex::new(HashMap::new()),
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
            self.clear_apk_state();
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

    fn invalidate_catalog(&self) {
        if let Ok(mut catalog) = self.catalog.lock() {
            catalog.devices.clear();
            catalog.selected = None;
            catalog.revision = catalog.revision.saturating_add(1);
        }
        self.clear_apk_state();
    }

    fn invalidate_selection(&self) {
        if let Ok(mut catalog) = self.catalog.lock() {
            catalog.selected = None;
        }
        self.clear_apk_state();
    }

    fn clear_apk_state(&self) {
        if let Ok(mut snapshots) = self.inventory_snapshots.lock() {
            snapshots.clear();
        }
        if let Ok(mut cache) = self.metadata_cache.lock() {
            cache.clear();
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
        let _operation = self.lock_operation()?;
        let result = self.refresh_inner(cancellation);
        match result {
            Ok((tool, devices)) => self.update_catalog(tool, devices),
            Err(error) => {
                self.invalidate_catalog();
                Err(error)
            }
        }
    }

    fn select(
        &self,
        id: DeviceId,
        revision: u64,
        operator_authorized: bool,
    ) -> Result<DeviceSession, DeviceError> {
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
        self.clear_apk_state();
        Ok(session)
    }

    fn clear_selection(&self) -> Result<(), DeviceError> {
        let mut catalog = self
            .catalog
            .lock()
            .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?;
        catalog.selected = None;
        self.clear_apk_state();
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
        if result.is_err() {
            self.invalidate_selection();
        }
        result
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
        let current_devices = self.read_device_list(&executable.path, cancellation)?;
        let current = current_devices
            .iter()
            .find(|device| device.serial == *serial)
            .ok_or_else(|| DeviceError::new(DeviceErrorCode::SelectionExpired))?;
        if current.state != DeviceState::Ready
            || !matches!(
                current.transport,
                DeviceTransport::Usb | DeviceTransport::Emulator
            )
            || current.transport_id.as_ref() != Some(transport_id)
        {
            return Err(DeviceError::new(DeviceErrorCode::SelectionExpired));
        }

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

        let final_devices = self.read_device_list(&executable.path, cancellation)?;
        if !final_devices.iter().any(|device| {
            device.serial == *serial
                && device.state == DeviceState::Ready
                && device.transport_id.as_ref() == Some(transport_id)
                && matches!(
                    device.transport,
                    DeviceTransport::Usb | DeviceTransport::Emulator
                )
        }) {
            return Err(DeviceError::new(DeviceErrorCode::SelectionExpired));
        }

        if session.revision != self.current_revision()? || !self.session_is_current(session)? {
            return Err(DeviceError::new(DeviceErrorCode::SelectionExpired));
        }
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
            if session.revision != catalog.revision || !session.operator_authorized() {
                return Err(DeviceError::new(DeviceErrorCode::SelectionExpired));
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
        let still_connected = current_devices.iter().any(|device| {
            device.serial == *serial
                && device.state == DeviceState::Ready
                && matches!(
                    device.transport,
                    DeviceTransport::Usb | DeviceTransport::Emulator
                )
                && device.transport_id.as_ref() == Some(transport_id)
        });
        if !still_connected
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
        let output = self.executor.run(
            executable,
            AdbOperation::ListUsers {
                serial: serial.as_str(),
                transport_id: transport_id.as_str(),
            },
            cancellation,
        )?;
        if !output.success {
            return Err(DeviceError::new(DeviceErrorCode::AdbCommandFailed));
        }
        parse_users(&output.stdout)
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

        let package_output = self.executor.run(
            &executable.path,
            AdbOperation::ListPackages {
                serial: serial.as_str(),
                transport_id: transport_id.as_str(),
                user_id: user_id.raw(),
            },
            cancellation,
        )?;
        if !package_output.success {
            return Err(DeviceError::new(DeviceErrorCode::AdbCommandFailed));
        }
        let packages = parse_package_list(&package_output.stdout)?;

        let detail_output = self.executor.run(
            &executable.path,
            AdbOperation::DumpPackages {
                serial: serial.as_str(),
                transport_id: transport_id.as_str(),
            },
            cancellation,
        );
        let details =
            parse_optional_output(detail_output, parse_package_dump, user_id, cancellation)?;

        let launcher_output = self.executor.run(
            &executable.path,
            AdbOperation::QueryLaunchers {
                serial: serial.as_str(),
                transport_id: transport_id.as_str(),
                user_id: user_id.raw(),
            },
            cancellation,
        );
        let launchers = parse_optional_output(
            launcher_output,
            |bytes, _| parse_launcher_packages(bytes),
            user_id,
            cancellation,
        )?;

        self.verify_inventory_session(
            &executable.path,
            &session,
            &serial,
            &transport_id,
            cancellation,
        )?;
        let (applications, completeness, issues) =
            combine_packages(packages, details.as_ref(), launchers.as_ref());
        let inventory = ApplicationInventory {
            device_id: session.device_id,
            session_revision: session.revision,
            user,
            applications,
            completeness,
            issues,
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

    fn read_metadata_inner(
        &self,
        user_id: AndroidUserId,
        package_id: &str,
        locale: &str,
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
            self.verify_inventory_session(
                &executable.path,
                &session,
                &serial,
                &transport_id,
                cancellation,
            )?;
            return Ok(cached);
        }

        let paths_output = self.executor.run(
            &executable.path,
            AdbOperation::ResolveApkPaths {
                serial: serial.as_str(),
                transport_id: transport_id.as_str(),
                user_id: user_id.raw(),
                package_id,
            },
            cancellation,
        )?;
        if !paths_output.success {
            return Err(DeviceError::new(DeviceErrorCode::ApkNotAccessible));
        }
        let paths = parse_apk_paths(&paths_output.stdout)?;
        let mut labels = HashMap::<String, LocalizedApplicationLabel>::new();
        let mut base_manifest = None;
        let mut icon = ApplicationIconMetadata {
            state: ApplicationIconState::Missing,
            adaptive: false,
            data_url: None,
        };
        let mut signing_certificates = Observation::Unknown;
        let mut base_fingerprints = None;
        let mut split_names = Vec::new();
        let mut transferred_bytes = 0usize;

        for (index, path) in paths.iter().enumerate() {
            if cancellation.is_cancelled() {
                return Err(cancellation_error(cancellation));
            }
            let apk_output = self.executor.run(
                &executable.path,
                AdbOperation::ReadApk {
                    serial: serial.as_str(),
                    transport_id: transport_id.as_str(),
                    path,
                },
                cancellation,
            )?;
            if !apk_output.success {
                return Err(DeviceError::new(DeviceErrorCode::ApkNotAccessible));
            }
            if apk_output.stdout.len() > 64 * 1024 * 1024 {
                return Err(DeviceError::new(DeviceErrorCode::ApkLimitExceeded));
            }
            transferred_bytes =
                next_apk_transfer_total(transferred_bytes, apk_output.stdout.len())?;
            let analysis =
                self.apk_analyzer
                    .analyze_apk(&apk_output.stdout, package_id, cancellation)?;
            if cancellation.is_cancelled() {
                return Err(cancellation_error(cancellation));
            }
            if index == 0 {
                base_manifest = Some(analysis.manifest.clone());
                signing_certificates = analysis.signing_certificates.clone();
                base_fingerprints = signer_fingerprints(&analysis.signing_certificates);
            } else {
                if let Some(name) = analysis.manifest.split_names.first() {
                    split_names.push(name.clone());
                }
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
            if matches!(
                icon.state,
                ApplicationIconState::Missing
                    | ApplicationIconState::Unknown
                    | ApplicationIconState::Unsupported
            ) && matches!(
                analysis.icon.state,
                ApplicationIconState::Available | ApplicationIconState::FullyTransparent
            ) {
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
        };
        self.cache_metadata(cache_key, metadata.clone())?;
        Ok(metadata)
    }
}

fn parse_optional_output<T>(
    output: Result<crate::process::ProcessOutput, DeviceError>,
    parse: impl FnOnce(&[u8], AndroidUserId) -> Result<T, DeviceError>,
    user_id: AndroidUserId,
    cancellation: &CancellationToken,
) -> Result<Option<T>, DeviceError> {
    if cancellation.is_cancelled() {
        return Err(cancellation_error(cancellation));
    }
    match output {
        Ok(output) if output.success => Ok(parse(&output.stdout, user_id).ok()),
        Ok(_) => Ok(None),
        Err(error)
            if matches!(
                error.code,
                DeviceErrorCode::AdbCommandFailed
                    | DeviceErrorCode::TimedOut
                    | DeviceErrorCode::OutputLimitExceeded
                    | DeviceErrorCode::MalformedResponse
                    | DeviceErrorCode::InventoryLimitExceeded
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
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
            Err(error) => {
                if error.code != DeviceErrorCode::UserNotAvailable
                    && error.code != DeviceErrorCode::Cancelled
                {
                    self.invalidate_selection();
                }
                Err(error)
            }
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
            Err(error) => {
                if error.code != DeviceErrorCode::UserNotAvailable
                    && error.code != DeviceErrorCode::Cancelled
                {
                    self.invalidate_selection();
                }
                Err(error)
            }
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
        let result = self.read_metadata_inner(user_id, package_id, locale, cancellation);
        if result.as_ref().is_err_and(|error| {
            matches!(
                error.code,
                DeviceErrorCode::SelectionExpired | DeviceErrorCode::DeviceNotReady
            )
        }) {
            self.invalidate_selection();
        }
        result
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

fn valid_remote_apk_path(path: &str) -> bool {
    const ROOTS: [&str; 11] = [
        "/mnt/expand/",
        "/data/app/",
        "/system/app/",
        "/system/priv-app/",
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
        MAX_APK_TRANSFER_BYTES, next_apk_transfer_total, parse_apk_paths, valid_remote_apk_path,
    };
    use sairtrace_core::device::DeviceErrorCode;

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
    fn total_split_transfer_has_a_fixed_aggregate_cap() {
        assert_eq!(
            next_apk_transfer_total(MAX_APK_TRANSFER_BYTES - 10, 10).unwrap(),
            MAX_APK_TRANSFER_BYTES
        );
        assert_eq!(
            next_apk_transfer_total(MAX_APK_TRANSFER_BYTES - 10, 11)
                .expect_err("aggregate byte cap")
                .code,
            DeviceErrorCode::ApkLimitExceeded
        );
    }
}
