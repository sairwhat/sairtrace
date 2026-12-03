use std::{
    collections::HashMap,
    path::Path,
    sync::{
        Arc, Mutex, TryLockError,
        atomic::{AtomicU64, Ordering},
    },
};

use sairtrace_core::application::{
    AndroidUser, AndroidUserId, ApplicationInventory, ApplicationInventoryService,
    ApplicationUsersSnapshot,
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
        parse_users,
    },
    process::{AdbOperation, ProcessExecutor, SystemProcessExecutor},
};

const MAX_DEVICES: usize = 64;
const MAX_SERIAL_BYTES: usize = 128;
const MAX_TRANSPORT_ID_BYTES: usize = 20;
const MAX_METADATA_BYTES: usize = 128;
const METADATA_PROPERTIES: [(&str, MetadataKey); 4] = [
    ("ro.product.manufacturer", MetadataKey::Manufacturer),
    ("ro.product.model", MetadataKey::Model),
    ("ro.build.version.release", MetadataKey::AndroidRelease),
    ("ro.build.version.sdk", MetadataKey::ApiLevel),
];

pub struct AdbDeviceService {
    sdk_roots: Result<Vec<SdkRoot>, DeviceError>,
    executor: Arc<dyn ProcessExecutor>,
    operation_gate: Mutex<()>,
    catalog: Mutex<CatalogState>,
    next_device_id: AtomicU64,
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
        Self {
            sdk_roots,
            executor,
            operation_gate: Mutex::new(()),
            catalog: Mutex::new(CatalogState::default()),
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
            return Err(DeviceError::new(DeviceErrorCode::Cancelled));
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
    }

    fn invalidate_selection(&self) {
        if let Ok(mut catalog) = self.catalog.lock() {
            catalog.selected = None;
        }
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
            return Err(DeviceError::new(DeviceErrorCode::Cancelled));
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
        Ok(session)
    }

    fn clear_selection(&self) -> Result<(), DeviceError> {
        let mut catalog = self
            .catalog
            .lock()
            .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?;
        catalog.selected = None;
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
                return Err(DeviceError::new(DeviceErrorCode::Cancelled));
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
            return Err(DeviceError::new(DeviceErrorCode::Cancelled));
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
            return Err(DeviceError::new(DeviceErrorCode::Cancelled));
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
        Ok(ApplicationInventory {
            device_id: session.device_id,
            session_revision: session.revision,
            user,
            applications,
            completeness,
            issues,
        })
    }
}

fn parse_optional_output<T>(
    output: Result<crate::process::ProcessOutput, DeviceError>,
    parse: impl FnOnce(&[u8], AndroidUserId) -> Result<T, DeviceError>,
    user_id: AndroidUserId,
    cancellation: &CancellationToken,
) -> Result<Option<T>, DeviceError> {
    if cancellation.is_cancelled() {
        return Err(DeviceError::new(DeviceErrorCode::Cancelled));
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
