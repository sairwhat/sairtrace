use std::{
    collections::VecDeque,
    fs,
    path::Path,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use sairtrace_core::{
    application::{AndroidUserId, ApplicationInventoryService},
    detection::ScanDataSource,
    device::{
        AdbToolSource, CancellationToken, DeviceError, DeviceErrorCode, DeviceService, DeviceState,
        DeviceTransport, MetadataField, MetadataUnavailableReason,
    },
    permission::ApplicationPermissionService,
};

use crate::{
    discovery::SdkRoot,
    process::{AdbOperation, ProcessExecutor, ProcessOutput, SecureSettingKey},
    service::{AdbDeviceService, ApkInspector},
};
use sairtrace_apk::{ApkAnalysis, ApkAnalyzer};
use sairtrace_core::application::{
    ApplicationIconMetadata, ApplicationIconState, ApplicationLabelState,
    ApplicationManifestMetadata, ApplicationMetadataService, ApplicationMetadataWarning,
    ApplicationMetadataWarningCode, LocalizedApplicationLabel, Observation,
};

#[derive(Clone)]
struct Reply {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    success: bool,
    exit_code: Option<i32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RecordedOperation {
    Version,
    ListDevices,
    ReadProperty {
        serial: String,
        transport_id: String,
        property: &'static str,
    },
    ListUsers {
        serial: String,
        transport_id: String,
    },
    ListPackages {
        serial: String,
        transport_id: String,
        user_id: u32,
        include_installer: bool,
    },
    DumpPackages {
        serial: String,
        transport_id: String,
    },
    QueryLaunchers {
        serial: String,
        transport_id: String,
        user_id: u32,
    },
    ResolveApkPaths {
        serial: String,
        transport_id: String,
        user_id: u32,
        package_id: String,
    },
    EstimateApkSizes {
        serial: String,
        transport_id: String,
        paths: Vec<String>,
    },
    ReadApk {
        serial: String,
        transport_id: String,
        path: String,
    },
    DumpApplicationPermissions {
        serial: String,
        transport_id: String,
        package_id: String,
    },
    ReadApplicationAppOps {
        serial: String,
        transport_id: String,
        user_id: u32,
        package_id: String,
    },
    ReadSecureSetting {
        serial: String,
        transport_id: String,
        user_id: u32,
        key: SecureSettingKey,
    },
    DumpDevicePolicy {
        serial: String,
        transport_id: String,
    },
    DumpDeviceIdle {
        serial: String,
        transport_id: String,
    },
}

#[derive(Default)]
struct FakeExecutor {
    replies: Mutex<VecDeque<Reply>>,
    operations: Mutex<Vec<RecordedOperation>>,
}

struct FakeApkInspector;

impl ApkInspector for FakeApkInspector {
    fn analyze_apk_file(
        &self,
        _apk_path: &Path,
        expected_package_id: &str,
        cancellation: &CancellationToken,
    ) -> Result<ApkAnalysis, DeviceError> {
        if cancellation.is_cancelled() {
            return Err(DeviceError::new(DeviceErrorCode::Cancelled));
        }
        Ok(ApkAnalysis {
            labels: vec![
                LocalizedApplicationLabel {
                    locale: "en-US".into(),
                    state: ApplicationLabelState::Available,
                    value: Some("Example Tool".into()),
                },
                LocalizedApplicationLabel {
                    locale: "fr".into(),
                    state: ApplicationLabelState::Available,
                    value: Some("Outil exemple".into()),
                },
            ],
            icon: ApplicationIconMetadata {
                state: ApplicationIconState::Unavailable,
                adaptive: false,
                data_url: None,
            },
            manifest: ApplicationManifestMetadata {
                package_id: Observation::Available(expected_package_id.to_owned()),
                version_name: Observation::Available("1.2.3".into()),
                version_code: Observation::Available(42),
                minimum_sdk: Observation::Available(23),
                target_sdk: Observation::Available(35),
                split_names: Vec::new(),
            },
            signing_certificates: Observation::Unavailable,
            warnings: vec![ApplicationMetadataWarning {
                code: ApplicationMetadataWarningCode::IconFrameworkResourceUnavailable,
                observed: None,
                limit: None,
            }],
        })
    }
}

impl FakeExecutor {
    fn new(replies: impl IntoIterator<Item = Reply>) -> Self {
        Self {
            replies: Mutex::new(replies.into_iter().collect()),
            operations: Mutex::new(Vec::new()),
        }
    }

    fn operations(&self) -> Vec<RecordedOperation> {
        self.operations.lock().expect("operation log lock").clone()
    }
}

impl ProcessExecutor for FakeExecutor {
    fn run(
        &self,
        _executable: &Path,
        operation: AdbOperation<'_>,
        cancellation: &CancellationToken,
    ) -> Result<ProcessOutput, DeviceError> {
        if cancellation.is_cancelled() {
            return Err(DeviceError::new(DeviceErrorCode::Cancelled));
        }

        let recorded = match operation {
            AdbOperation::Version => RecordedOperation::Version,
            AdbOperation::ListDevices => RecordedOperation::ListDevices,
            AdbOperation::ReadProperty {
                serial,
                transport_id,
                property,
            } => RecordedOperation::ReadProperty {
                serial: serial.to_owned(),
                transport_id: transport_id.to_owned(),
                property,
            },
            AdbOperation::ListUsers {
                serial,
                transport_id,
            } => RecordedOperation::ListUsers {
                serial: serial.to_owned(),
                transport_id: transport_id.to_owned(),
            },
            AdbOperation::ListPackages {
                serial,
                transport_id,
                user_id,
                include_installer,
            } => RecordedOperation::ListPackages {
                serial: serial.to_owned(),
                transport_id: transport_id.to_owned(),
                user_id,
                include_installer,
            },
            AdbOperation::DumpPackages {
                serial,
                transport_id,
            } => RecordedOperation::DumpPackages {
                serial: serial.to_owned(),
                transport_id: transport_id.to_owned(),
            },
            AdbOperation::QueryLaunchers {
                serial,
                transport_id,
                user_id,
            } => RecordedOperation::QueryLaunchers {
                serial: serial.to_owned(),
                transport_id: transport_id.to_owned(),
                user_id,
            },
            AdbOperation::ResolveApkPaths {
                serial,
                transport_id,
                user_id,
                package_id,
            } => RecordedOperation::ResolveApkPaths {
                serial: serial.to_owned(),
                transport_id: transport_id.to_owned(),
                user_id,
                package_id: package_id.to_owned(),
            },
            AdbOperation::EstimateApkSizes {
                serial,
                transport_id,
                paths,
            } => RecordedOperation::EstimateApkSizes {
                serial: serial.to_owned(),
                transport_id: transport_id.to_owned(),
                paths: paths.to_vec(),
            },
            AdbOperation::ReadApk {
                serial,
                transport_id,
                path,
            } => RecordedOperation::ReadApk {
                serial: serial.to_owned(),
                transport_id: transport_id.to_owned(),
                path: path.to_owned(),
            },
            AdbOperation::DumpApplicationPermissions {
                serial,
                transport_id,
                package_id,
            } => RecordedOperation::DumpApplicationPermissions {
                serial: serial.to_owned(),
                transport_id: transport_id.to_owned(),
                package_id: package_id.to_owned(),
            },
            AdbOperation::ReadApplicationAppOps {
                serial,
                transport_id,
                user_id,
                package_id,
            } => RecordedOperation::ReadApplicationAppOps {
                serial: serial.to_owned(),
                transport_id: transport_id.to_owned(),
                user_id,
                package_id: package_id.to_owned(),
            },
            AdbOperation::ReadSecureSetting {
                serial,
                transport_id,
                user_id,
                key,
            } => RecordedOperation::ReadSecureSetting {
                serial: serial.to_owned(),
                transport_id: transport_id.to_owned(),
                user_id,
                key,
            },
            AdbOperation::DumpDevicePolicy {
                serial,
                transport_id,
            } => RecordedOperation::DumpDevicePolicy {
                serial: serial.to_owned(),
                transport_id: transport_id.to_owned(),
            },
            AdbOperation::DumpDeviceIdle {
                serial,
                transport_id,
            } => RecordedOperation::DumpDeviceIdle {
                serial: serial.to_owned(),
                transport_id: transport_id.to_owned(),
            },
        };
        self.operations
            .lock()
            .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?
            .push(recorded);

        let reply = self
            .replies
            .lock()
            .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?
            .pop_front()
            .ok_or_else(|| DeviceError::new(DeviceErrorCode::Internal))?;
        if reply.stdout.len() > operation.max_output_bytes()
            || reply.stderr.len() > operation.max_stderr_bytes()
        {
            return Err(DeviceError::new(DeviceErrorCode::OutputLimitExceeded));
        }
        Ok(ProcessOutput {
            stdout: reply.stdout,
            stderr: reply.stderr,
            success: reply.success,
            exit_code: reply.exit_code,
        })
    }
}

fn reply(text: &str) -> Reply {
    Reply {
        stdout: text.as_bytes().to_vec(),
        stderr: Vec::new(),
        success: true,
        exit_code: Some(0),
    }
}

fn failed_reply(text: &str) -> Reply {
    Reply {
        stdout: text.as_bytes().to_vec(),
        stderr: Vec::new(),
        success: false,
        exit_code: Some(1),
    }
}

fn failed_reply_with_stderr(stderr: &str, exit_code: i32) -> Reply {
    Reply {
        stdout: Vec::new(),
        stderr: stderr.as_bytes().to_vec(),
        success: false,
        exit_code: Some(exit_code),
    }
}

fn version_reply() -> Reply {
    reply("Android Debug Bridge version 1.0.41\nVersion 37.0.3\n")
}

fn device_list_reply(list: &str) -> Reply {
    reply(&format!("List of devices attached\n{list}"))
}

struct ServiceFixture {
    service: AdbDeviceService,
    executor: Arc<FakeExecutor>,
    sdk_root: std::path::PathBuf,
}

impl Drop for ServiceFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.sdk_root);
    }
}

fn service_with(replies: impl IntoIterator<Item = Reply>) -> ServiceFixture {
    service_with_analyzer(replies, Arc::new(ApkAnalyzer::new()))
}

fn service_with_fake_apk(replies: impl IntoIterator<Item = Reply>) -> ServiceFixture {
    service_with_analyzer(replies, Arc::new(FakeApkInspector))
}

fn service_with_analyzer(
    replies: impl IntoIterator<Item = Reply>,
    analyzer: Arc<dyn ApkInspector>,
) -> ServiceFixture {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock should be after UNIX epoch")
        .as_nanos();
    let sdk_root = std::env::temp_dir().join(format!("sairtrace-adb-service-{unique}"));
    let platform_tools = sdk_root.join("platform-tools");
    fs::create_dir_all(&platform_tools).expect("create SDK fixture");
    fs::write(
        platform_tools.join(if cfg!(windows) { "adb.exe" } else { "adb" }),
        b"synthetic ADB placeholder; never executed by fake runner",
    )
    .expect("write SDK fixture");

    let executor = Arc::new(FakeExecutor::new(replies));
    let service = AdbDeviceService::with_services(
        Ok(vec![SdkRoot {
            path: sdk_root.clone(),
            source: AdbToolSource::AndroidSdkRoot,
        }]),
        executor.clone(),
        analyzer,
    );
    ServiceFixture {
        service,
        executor,
        sdk_root,
    }
}

#[test]
fn simulated_device_states_are_parsed_without_exposing_serials() {
    let fixture = service_with([
        version_reply(),
        device_list_reply(
            "USB-A device transport_id:1 product:panther model:Pixel_8\n\
             USB-B unauthorized transport_id:2 product:akita model:Pixel_8a\n\
             USB-C offline transport_id:3\n\
             emulator-5554 device transport_id:4 model:Pixel_API_35\n\
             192.0.2.10:5555 device transport_id:5 model:Network_Device\n",
        ),
    ]);

    let snapshot = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("synthetic ADB response should parse");

    assert_eq!(snapshot.devices.len(), 5);
    assert_eq!(snapshot.tool.version, "37.0.3 (ADB 1.0.41)");
    assert!(snapshot.devices.iter().any(|device| {
        device.state == DeviceState::Unauthorized
            && device.model_hint.as_deref() == Some("Pixel 8a")
    }));
    assert!(snapshot.devices.iter().any(|device| {
        device.state == DeviceState::Offline && device.transport == DeviceTransport::Usb
    }));
    assert!(snapshot.devices.iter().any(|device| {
        device.transport == DeviceTransport::Emulator && device.state == DeviceState::Ready
    }));
    assert!(
        snapshot
            .devices
            .iter()
            .any(|device| { device.transport == DeviceTransport::NetworkUnsupported })
    );
    assert!(snapshot.selected.is_none());
    let visible = format!("{snapshot:?}");
    assert!(!visible.contains("USB-A"));
    assert!(!visible.contains("USB-B"));
}

#[test]
fn scan_selection_lease_prevents_retargeting_until_scan_finishes() {
    let fixture = service_with([
        version_reply(),
        device_list_reply("USB-A device transport_id:1 product:panther model:Pixel_8\n"),
    ]);
    let snapshot = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("synthetic ADB response should parse");
    let selected_device = snapshot.devices[0].id;
    let selection_lease = fixture
        .service
        .lock_scan_selection()
        .expect("one scan can pin the selected session");

    let error = fixture
        .service
        .select(selected_device, snapshot.revision, true)
        .expect_err("device selection cannot change during a scan");
    assert_eq!(error.code, DeviceErrorCode::Busy);

    drop(selection_lease);
    fixture
        .service
        .select(selected_device, snapshot.revision, true)
        .expect("selection can proceed after the scan releases its lease");
}

#[test]
fn selection_requires_a_current_ready_device_and_explicit_operator_authorization() {
    let fixture = service_with([
        version_reply(),
        device_list_reply(
            "USB-A device transport_id:1 model:First\nUSB-B device transport_id:2 model:Second\nUSB-C unauthorized transport_id:3 model:Third\n",
        ),
    ]);
    let snapshot = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("refresh fixture");
    let selected = snapshot
        .devices
        .iter()
        .find(|device| device.model_hint.as_deref() == Some("Second"))
        .expect("second device should exist");

    let denied = fixture
        .service
        .select(selected.id, snapshot.revision, false)
        .expect_err("selection without confirmation must fail");
    assert_eq!(denied.code, DeviceErrorCode::AuthorizationRequired);

    let unauthorized = snapshot
        .devices
        .iter()
        .find(|device| device.model_hint.as_deref() == Some("Third"))
        .expect("unauthorized device should exist");
    let not_ready = fixture
        .service
        .select(unauthorized.id, snapshot.revision, true)
        .expect_err("unauthorized device must not be selected");
    assert_eq!(not_ready.code, DeviceErrorCode::DeviceNotReady);

    let session = fixture
        .service
        .select(selected.id, snapshot.revision, true)
        .expect("confirmed ready device should be selectable");
    assert!(session.operator_authorized());
}

#[test]
fn metadata_uses_only_the_explicitly_selected_serial() {
    let fixture = service_with([
        version_reply(),
        device_list_reply(
            "USB-A device transport_id:1 model:First\nUSB-B device transport_id:2 model:Second\n",
        ),
        version_reply(),
        device_list_reply(
            "USB-A device transport_id:1 model:First\nUSB-B device transport_id:2 model:Second\n",
        ),
        reply("Google\n"),
        reply("Pixel 8\n"),
        reply("16\n"),
        reply("36\n"),
        device_list_reply(
            "USB-A device transport_id:1 model:First\nUSB-B device transport_id:2 model:Second\n",
        ),
    ]);
    let snapshot = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("refresh fixture");
    let selected = snapshot
        .devices
        .iter()
        .find(|device| device.model_hint.as_deref() == Some("Second"))
        .expect("selected device should exist");
    fixture
        .service
        .select(selected.id, snapshot.revision, true)
        .expect("operator confirms selected device");

    let metadata = fixture
        .service
        .read_selected_metadata(&CancellationToken::new())
        .expect("metadata fixture");
    assert_eq!(
        metadata.manufacturer,
        MetadataField::Available("Google".into())
    );
    assert_eq!(metadata.model, MetadataField::Available("Pixel 8".into()));
    assert_eq!(
        metadata.android_release,
        MetadataField::Available("16".into())
    );
    assert_eq!(metadata.api_level, MetadataField::Available("36".into()));

    let property_calls = fixture
        .executor
        .operations()
        .into_iter()
        .filter_map(|operation| match operation {
            RecordedOperation::ReadProperty {
                serial,
                transport_id,
                property,
            } => Some((serial, transport_id, property)),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(property_calls.len(), 4);
    assert!(
        property_calls
            .iter()
            .all(|(serial, transport_id, _)| serial == "USB-B" && transport_id == "2")
    );
    assert!(
        property_calls
            .iter()
            .all(|(serial, _, _)| serial != "USB-A")
    );
}

#[test]
fn disconnect_invalidates_selection_without_falling_back_to_another_device() {
    let fixture = service_with([
        version_reply(),
        device_list_reply(
            "USB-A device transport_id:1 model:First\nUSB-B device transport_id:2 model:Second\n",
        ),
        version_reply(),
        device_list_reply("USB-A device transport_id:1 model:First\n"),
    ]);
    let first = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("first refresh");
    let selected = first
        .devices
        .iter()
        .find(|device| device.model_hint.as_deref() == Some("Second"))
        .expect("second device exists");
    fixture
        .service
        .select(selected.id, first.revision, true)
        .expect("select second device explicitly");

    let second = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("refresh after disconnect");
    assert_eq!(second.devices.len(), 1);
    assert!(second.selected.is_none());
    assert_eq!(
        fixture
            .service
            .read_selected_metadata(&CancellationToken::new())
            .expect_err("selection must not fall back")
            .code,
        DeviceErrorCode::SelectionRequired
    );
    assert!(
        !fixture
            .executor
            .operations()
            .iter()
            .any(|operation| { matches!(operation, RecordedOperation::ReadProperty { .. }) })
    );
}

#[test]
fn network_transport_and_stale_revisions_cannot_be_selected() {
    let fixture = service_with([
        version_reply(),
        device_list_reply(
            "192.0.2.10:5555 device transport_id:1 model:Network\nUSB-A device transport_id:2 model:Local\n",
        ),
        version_reply(),
        device_list_reply(
            "192.0.2.10:5555 device transport_id:1 model:Network\nUSB-A device transport_id:2 model:Local\nUSB-B device transport_id:3 model:New\n",
        ),
    ]);
    let first = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("first refresh");
    let network = first
        .devices
        .iter()
        .find(|device| device.transport == DeviceTransport::NetworkUnsupported)
        .expect("network device should be identified");
    assert_eq!(
        fixture
            .service
            .select(network.id, first.revision, true)
            .expect_err("wireless is out of scope")
            .code,
        DeviceErrorCode::UnsupportedTransport
    );

    let changed = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("new device changes catalog revision");
    let stale = first
        .devices
        .iter()
        .find(|device| device.transport == DeviceTransport::Usb)
        .expect("USB device should be present");
    assert_eq!(
        fixture
            .service
            .select(stale.id, first.revision, true)
            .expect_err("old revision must fail")
            .code,
        DeviceErrorCode::SelectionExpired
    );
    assert!(changed.revision > first.revision);
}

#[test]
fn changed_transport_session_invalidates_the_previous_selection() {
    let fixture = service_with([
        version_reply(),
        device_list_reply("USB-A device transport_id:11 model:Pixel\n"),
        version_reply(),
        device_list_reply("USB-A device transport_id:12 model:Pixel\n"),
    ]);
    let first = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("first connection session");
    let device = &first.devices[0];
    fixture
        .service
        .select(device.id, first.revision, true)
        .expect("select current transport session");

    let changed = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("new ADB transport session");
    assert!(changed.revision > first.revision);
    assert!(changed.selected.is_none());
    assert_ne!(changed.devices[0].id, device.id);
}

#[test]
fn metadata_never_falls_back_when_the_transport_session_changes() {
    let fixture = service_with([
        version_reply(),
        device_list_reply("USB-A device transport_id:21 model:Pixel\n"),
        version_reply(),
        device_list_reply("USB-A device transport_id:22 model:Pixel\n"),
    ]);
    let snapshot = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("initial connection");
    fixture
        .service
        .select(snapshot.devices[0].id, snapshot.revision, true)
        .expect("select initial transport");

    let error = fixture
        .service
        .read_selected_metadata(&CancellationToken::new())
        .expect_err("changed transport ID must expire selection");
    assert_eq!(error.code, DeviceErrorCode::SelectionExpired);
    assert!(
        fixture
            .executor
            .operations()
            .iter()
            .all(|operation| !matches!(operation, RecordedOperation::ReadProperty { .. }))
    );
}

#[test]
fn selection_fails_closed_when_adb_has_no_session_identity() {
    let fixture = service_with([
        version_reply(),
        device_list_reply("USB-A device model:Pixel\n"),
    ]);
    let snapshot = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("device state can still be listed");
    assert!(!snapshot.devices[0].session_identity_available);
    assert_eq!(
        fixture
            .service
            .select(snapshot.devices[0].id, snapshot.revision, true)
            .expect_err("unstable session identity must not be selected")
            .code,
        DeviceErrorCode::SessionIdentityUnavailable
    );
}

#[test]
fn malformed_version_and_failed_adb_command_are_structured_errors() {
    let invalid_version = service_with([reply("not adb\n"), device_list_reply("")]);
    assert_eq!(
        invalid_version
            .service
            .refresh(&CancellationToken::new())
            .expect_err("invalid version output must fail")
            .code,
        DeviceErrorCode::InvalidAdbExecutable
    );
    assert_eq!(
        invalid_version.executor.operations(),
        vec![RecordedOperation::Version]
    );

    let failed_command = service_with([version_reply(), failed_reply("sensitive serial: USB-A\n")]);
    assert_eq!(
        failed_command
            .service
            .refresh(&CancellationToken::new())
            .expect_err("nonzero adb status must fail")
            .code,
        DeviceErrorCode::AdbCommandFailed
    );
}

#[test]
fn malformed_device_output_does_not_become_an_empty_list() {
    let fixture = service_with([version_reply(), reply("this is not a devices response\n")]);
    assert_eq!(
        fixture
            .service
            .refresh(&CancellationToken::new())
            .expect_err("malformed output must be explicit")
            .code,
        DeviceErrorCode::MalformedResponse
    );
}

#[test]
fn metadata_keeps_empty_and_invalid_fields_explicit() {
    let fixture = service_with([
        version_reply(),
        device_list_reply("USB-A device transport_id:5 model:Pixel\n"),
        version_reply(),
        device_list_reply("USB-A device transport_id:5 model:Pixel\n"),
        reply("\n"),
        reply("Pixel\u{0001}\n"),
        reply("16\n"),
        reply("not-a-number\n"),
        device_list_reply("USB-A device transport_id:5 model:Pixel\n"),
    ]);
    let snapshot = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("refresh fixture");
    let device = &snapshot.devices[0];
    fixture
        .service
        .select(device.id, snapshot.revision, true)
        .expect("select fixture device");

    let metadata = fixture
        .service
        .read_selected_metadata(&CancellationToken::new())
        .expect("partial metadata is returned explicitly");
    assert_eq!(
        metadata.manufacturer,
        MetadataField::Unavailable(MetadataUnavailableReason::EmptyValue)
    );
    assert_eq!(
        metadata.model,
        MetadataField::Unavailable(MetadataUnavailableReason::InvalidValue)
    );
    assert_eq!(
        metadata.android_release,
        MetadataField::Available("16".into())
    );
    assert_eq!(
        metadata.api_level,
        MetadataField::Unavailable(MetadataUnavailableReason::InvalidValue)
    );
}

#[test]
fn cancellation_before_refresh_never_starts_a_process() {
    let fixture = service_with([version_reply()]);
    let cancellation = CancellationToken::new();
    cancellation.cancel();

    assert_eq!(
        fixture
            .service
            .refresh(&cancellation)
            .expect_err("cancelled request must stop")
            .code,
        DeviceErrorCode::Cancelled
    );
    assert!(fixture.executor.operations().is_empty());
}

#[test]
fn application_inventory_is_batched_per_user_and_pinned_to_selected_session() {
    use sairtrace_core::application::{
        ApplicationEnabledState, ApplicationKind, InventoryCompleteness, LauncherVisibility,
        Observation,
    };

    let devices = device_list_reply("USB-A device transport_id:5 model:Authorized_Test_Device\n");
    let package_dump = reply(
        "Packages:\n  Package [com.example.tool] (abc):\n    versionName=1.2.3\n    flags=[ HAS_CODE ]\n    firstInstallTime=2024-01-02 03:04:05\n    lastUpdateTime=2024-02-03 04:05:06\n    User 0: installed=true enabled=1\n",
    );
    let fixture = service_with([
        version_reply(),
        devices.clone(),
        version_reply(),
        devices.clone(),
        reply("Users:\n  UserInfo{0:Owner:13} running\n"),
        devices.clone(),
        version_reply(),
        devices.clone(),
        reply("Users:\n  UserInfo{0:Owner:13} running\n"),
        reply("package:com.example.tool versionCode:123 installer=com.android.vending uid:10123\n"),
        package_dump,
        reply("com.example.tool/.MainActivity\n"),
        devices,
    ]);
    let snapshot = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("refresh device");
    let selected = snapshot.devices.first().expect("device");
    fixture
        .service
        .select(selected.id, snapshot.revision, true)
        .expect("authorized device selection");

    let users = fixture
        .service
        .list_application_users(&CancellationToken::new())
        .expect("list selected device profiles");
    assert_eq!(users.device_id, selected.id);
    assert_eq!(users.session_revision, snapshot.revision);
    assert_eq!(users.users.len(), 1);

    let inventory = fixture
        .service
        .read_application_inventory(AndroidUserId::from_raw(0), &CancellationToken::new())
        .expect("read-only selected profile inventory");
    assert_eq!(inventory.device_id, selected.id);
    assert_eq!(inventory.session_revision, snapshot.revision);
    assert_eq!(inventory.completeness, InventoryCompleteness::Complete);
    assert_eq!(inventory.applications.len(), 1);
    let app = &inventory.applications[0];
    assert_eq!(app.package_id, "com.example.tool");
    assert_eq!(app.version_name, Observation::Available("1.2.3".into()));
    assert_eq!(app.version_code, Observation::Available(123));
    assert_eq!(app.uid, Observation::Available(10123));
    assert_eq!(app.kind, ApplicationKind::ThirdParty);
    assert_eq!(app.enabled_state, ApplicationEnabledState::Enabled);
    assert_eq!(app.launcher_visibility, LauncherVisibility::Visible);

    let operations = fixture.executor.operations();
    assert!(operations.contains(&RecordedOperation::ListUsers {
        serial: "USB-A".into(),
        transport_id: "5".into(),
    }));
    assert!(operations.contains(&RecordedOperation::ListPackages {
        serial: "USB-A".into(),
        transport_id: "5".into(),
        user_id: 0,
        include_installer: true,
    }));
    assert!(operations.contains(&RecordedOperation::DumpPackages {
        serial: "USB-A".into(),
        transport_id: "5".into(),
    }));
    assert!(operations.contains(&RecordedOperation::QueryLaunchers {
        serial: "USB-A".into(),
        transport_id: "5".into(),
        user_id: 0,
    }));
}

#[test]
fn package_manager_installer_exception_falls_back_and_caches_session_capability() {
    use sairtrace_core::application::{InventoryCompleteness, InventoryIssue, Observation};

    let present = device_list_reply("USB-HW device transport_id:7 model:Huawei_Test\n");
    let package_list_error = failed_reply_with_stderr(
        "Exception occurred while executing:\njava.lang.IllegalArgumentException: Unknown package: com.vendor.missing\n",
        255,
    );
    let package_rows = reply(
        "package:com.huawei.localBackup versionCode:1 uid:10001\npackage:com.huawei.android.FloatTasks versionCode:2 uid:10002\n",
    );
    let package_dump = reply(
        "Packages:\n  Package [com.huawei.localBackup] (abc):\n    versionName=1.0\n    flags=[ HAS_CODE ]\n    User 0: installed=true enabled=1\n  Package [com.huawei.android.FloatTasks] (def):\n    versionName=2.0\n    flags=[ SYSTEM ]\n    User 0: installed=true enabled=1\n",
    );
    let launcher_rows = reply("com.huawei.localBackup/.MainActivity\n");
    let fixture = service_with([
        version_reply(),
        present.clone(),
        version_reply(),
        present.clone(),
        reply("Users:\n UserInfo{0:Owner:13} running\n"),
        package_list_error,
        present.clone(), // session is checked before the compatibility fallback
        package_rows.clone(),
        package_dump.clone(),
        launcher_rows.clone(),
        present.clone(),
        // The known session capability is reused on the next refresh.
        version_reply(),
        present.clone(),
        reply("Users:\n UserInfo{0:Owner:13} running\n"),
        package_rows,
        package_dump,
        launcher_rows,
        present,
    ]);
    let snapshot = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("refresh");
    fixture
        .service
        .select(snapshot.devices[0].id, snapshot.revision, true)
        .expect("select");

    for _ in 0..2 {
        let inventory = fixture
            .service
            .read_application_inventory(AndroidUserId::from_raw(0), &CancellationToken::new())
            .expect("basic package inventory remains available");
        assert_eq!(inventory.completeness, InventoryCompleteness::Partial);
        assert!(
            inventory
                .issues
                .contains(&InventoryIssue::InstallerMetadataUnavailable)
        );
        assert_eq!(inventory.applications.len(), 2);
        let mixed_case = inventory
            .applications
            .iter()
            .find(|application| application.package_id == "com.huawei.localBackup")
            .expect("mixed-case package ID is preserved");
        assert_eq!(mixed_case.installer_package, Observation::Unavailable);
        assert_eq!(
            mixed_case.launcher_visibility,
            sairtrace_core::application::LauncherVisibility::Visible
        );
        assert_eq!(inventory.diagnostics.len(), 1);
        let diagnostic = inventory.diagnostics[0];
        assert_eq!(diagnostic.code, DeviceErrorCode::AdbCommandFailed);
        assert_eq!(
            diagnostic.operation,
            Some(sairtrace_core::device::DeviceOperationKind::ListPackagesWithInstallerMetadata)
        );
        assert_eq!(
            diagnostic.stage,
            Some(sairtrace_core::device::DeviceOperationStage::InventoryRead)
        );
        assert_eq!(diagnostic.exit_code, Some(255));
        assert_eq!(
            diagnostic.technical_detail,
            Some(sairtrace_core::device::DeviceDiagnosticDetail::PackageManagerException)
        );
        assert_eq!(
            diagnostic.output_stream,
            Some(sairtrace_core::device::DeviceOutputStream::Stderr)
        );
        assert_eq!(diagnostic.limit_bytes, Some(4 * 1024 * 1024));
    }

    let package_modes = fixture
        .executor
        .operations()
        .into_iter()
        .filter_map(|operation| match operation {
            RecordedOperation::ListPackages {
                include_installer, ..
            } => Some(include_installer),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(package_modes, vec![true, false, false]);
}

#[test]
fn ordinary_inventory_command_failure_keeps_a_still_valid_selected_session() {
    let present = device_list_reply("USB-HW device transport_id:7 model:Huawei_Test\n");
    let fixture = service_with([
        version_reply(),
        present.clone(),
        version_reply(),
        present.clone(),
        reply("Users:\n UserInfo{0:Owner:13} running\n"),
        failed_reply_with_stderr("synthetic package-manager I/O failure\n", 1),
        // A separate pinned check confirms that the failed command did not
        // change the selected transport session.
        version_reply(),
        present.clone(),
        version_reply(),
        present,
    ]);
    let snapshot = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("refresh");
    fixture
        .service
        .select(snapshot.devices[0].id, snapshot.revision, true)
        .expect("select");

    let error = fixture
        .service
        .read_application_inventory(AndroidUserId::from_raw(0), &CancellationToken::new())
        .expect_err("ordinary package query failure is surfaced");
    assert_eq!(error.code, DeviceErrorCode::AdbCommandFailed);
    assert_eq!(
        error.stage,
        Some(sairtrace_core::device::DeviceOperationStage::InventoryRead)
    );
    let refreshed = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("session refresh");
    assert_eq!(refreshed.selected, Some(snapshot.devices[0].id));
}

#[test]
fn installer_query_failure_rechecks_authorization_before_fallback() {
    let present = device_list_reply("USB-HW device transport_id:7 model:Huawei_Test\n");
    let unauthorized = device_list_reply("USB-HW unauthorized transport_id:8 model:Huawei_Test\n");
    let fixture = service_with([
        version_reply(),
        present.clone(),
        version_reply(),
        present.clone(),
        reply("Users:\n UserInfo{0:Owner:13} running\n"),
        failed_reply_with_stderr(
            "Exception occurred while executing:\njava.lang.IllegalArgumentException: Unknown package: com.vendor.missing\n",
            255,
        ),
        unauthorized,
    ]);
    let snapshot = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("refresh");
    fixture
        .service
        .select(snapshot.devices[0].id, snapshot.revision, true)
        .expect("select");

    let error = fixture
        .service
        .read_application_inventory(AndroidUserId::from_raw(0), &CancellationToken::new())
        .expect_err("authorization change prevents package-list fallback");
    assert_eq!(error.code, DeviceErrorCode::AuthorizationRequired);
    assert_eq!(
        fixture
            .service
            .read_application_inventory(AndroidUserId::from_raw(0), &CancellationToken::new())
            .expect_err("authorization change clears the selection")
            .code,
        DeviceErrorCode::SelectionRequired
    );
    assert_eq!(
        fixture
            .executor
            .operations()
            .iter()
            .filter(|operation| matches!(operation, RecordedOperation::ListPackages { .. }))
            .count(),
        1,
        "the fallback must not run on an unauthorized transport"
    );
}

#[test]
fn permission_report_binds_package_user_session_and_keeps_special_access_sources_separate() {
    use sairtrace_core::permission::{
        AppOpsMode, PermissionEvidenceScope, PermissionGrantState, PermissionProbeOperation,
        PermissionProbeOutcome, PermissionReportCompleteness, PermissionRequestState,
        SpecialAccessKind, SpecialAccessState,
    };

    let present = device_list_reply("USB-A device transport_id:5 model:Authorized_Test_Device\n");
    let mut replies = metadata_inventory_replies(&present);
    let sanitized_duplicate_appops = format!(
        "Uid mode: SYSTEM_ALERT_WINDOW: allow\nGET_USAGE_STATS: ignore\nREQUEST_INSTALL_PACKAGES: default\nREAD_CONTACTS: allow\n{}",
        include_str!("../tests/fixtures/oneui-android13-appops-duplicates.txt")
            .lines()
            .skip(3)
            .collect::<Vec<_>>()
            .join("\n")
    );
    let sanitized_duplicate_appops = format!(
        "{sanitized_duplicate_appops}\nsynthetic malformed row\nanother synthetic malformed row\n"
    );
    let mut oversized_package_dump = String::from(
        "Package [com.example.tool] (abc):\n  requested permissions:\n    android.permission.INTERNET\n  User 0: installed=true\n    runtime permissions:\n",
    );
    let synthetic_tail_bytes =
        (4usize * 1024 * 1024 + 1).saturating_sub(oversized_package_dump.len());
    oversized_package_dump.push_str("  future package-manager field: ");
    oversized_package_dump.push_str(
        &"x".repeat(synthetic_tail_bytes.saturating_sub("  future package-manager field: ".len())),
    );
    assert!(oversized_package_dump.len() > 4 * 1024 * 1024);
    replies.extend([
        version_reply(),
        present.clone(),
        reply("Users:\n UserInfo{0:Owner:13} running\n"),
        reply(
            "Package [com.example.tool] (abc):\n  requested permissions:\n    android.permission.SYSTEM_ALERT_WINDOW\n    android.permission.PACKAGE_USAGE_STATS\n    android.permission.REQUEST_INSTALL_PACKAGES\n    android.permission.READ_CONTACTS\n  install permissions:\n    android.permission.SYSTEM_ALERT_WINDOW: granted=true\n    android.permission.PACKAGE_USAGE_STATS: granted=true\n    android.permission.REQUEST_INSTALL_PACKAGES: granted=true\n  User 0: installed=true\n    runtime permissions:\n      android.permission.READ_CONTACTS: granted=false, flags=[ USER_SET ]\n  Service Resolver Table:\n    Non-Data Actions:\n      android.accessibilityservice.AccessibilityService:\n        123 com.example.tool/.ReaderService filter 456 permission android.permission.BIND_ACCESSIBILITY_SERVICE\n      android.service.notification.NotificationListenerService:\n        123 com.example.tool/.ListenerService filter 456 permission android.permission.BIND_NOTIFICATION_LISTENER_SERVICE\n      android.net.VpnService:\n        123 com.example.tool/.VpnService filter 456 permission android.permission.BIND_VPN_SERVICE\n  Receiver Resolver Table:\n    Non-Data Actions:\n      android.app.action.DEVICE_ADMIN_ENABLED:\n        123 com.example.tool/.AdminReceiver filter 456\n",
        ),
        reply(
            "Uid mode: SYSTEM_ALERT_WINDOW: allow\nGET_USAGE_STATS: ignore\nREQUEST_INSTALL_PACKAGES: default\nREAD_CONTACTS: allow\n",
        ),
        reply("com.example.tool/.ReaderService\n"),
        reply("null\n"),
        reply(
            "  Enabled Device Admins (User 0, provisioningState: 0):\n      com.example.tool/.AdminReceiver:\n        uid=10123\n  Device Policy state:\n",
        ),
        reply("com.example.tool\n"),
        reply(
            "Whitelist system apps:\ncom.android.system\nWhitelist user apps:\ncom.example.tool\nWhitelist all app ids:\n1000\n",
        ),
        present.clone(),
        version_reply(),
        present.clone(),
        reply("Users:\n UserInfo{0:Owner:13} running\n"),
        reply(
            "Package [com.example.tool] (abc):\n  requested permissions:\n    android.permission.SYSTEM_ALERT_WINDOW\n    android.permission.PACKAGE_USAGE_STATS\n    android.permission.REQUEST_INSTALL_PACKAGES\n    android.permission.READ_CONTACTS\n  install permissions:\n    android.permission.SYSTEM_ALERT_WINDOW: granted=true\n    android.permission.PACKAGE_USAGE_STATS: granted=true\n    android.permission.REQUEST_INSTALL_PACKAGES: granted=true\n  User 0: installed=true\n    runtime permissions:\n      android.permission.READ_CONTACTS: granted=false, flags=[ USER_SET ]\n  Service Resolver Table:\n    Non-Data Actions:\n      android.accessibilityservice.AccessibilityService:\n        123 com.example.tool/.ReaderService filter 456 permission android.permission.BIND_ACCESSIBILITY_SERVICE\n      android.service.notification.NotificationListenerService:\n        123 com.example.tool/.ListenerService filter 456 permission android.permission.BIND_NOTIFICATION_LISTENER_SERVICE\n      android.net.VpnService:\n        123 com.example.tool/.VpnService filter 456 permission android.permission.BIND_VPN_SERVICE\n  Receiver Resolver Table:\n    Non-Data Actions:\n      android.app.action.DEVICE_ADMIN_ENABLED:\n        123 com.example.tool/.AdminReceiver filter 456\n",
        ),
        reply(&sanitized_duplicate_appops),
        present.clone(),
        version_reply(),
        present.clone(),
        reply("Users:\n UserInfo{0:Owner:13} running\n"),
        reply(&oversized_package_dump),
        reply("Uid mode: SYSTEM_ALERT_WINDOW: allow\nGET_USAGE_STATS: ignore\nREQUEST_INSTALL_PACKAGES: default\nREAD_CONTACTS: allow\n"),
        present.clone(),
    ]);
    let fixture = service_with(replies);
    let snapshot = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("refresh device");
    fixture
        .service
        .select(snapshot.devices[0].id, snapshot.revision, true)
        .expect("select authorized device");
    fixture
        .service
        .read_application_inventory(AndroidUserId::from_raw(0), &CancellationToken::new())
        .expect("inventory establishes selected package identity");

    let report = fixture
        .service
        .read_application_permissions(
            AndroidUserId::from_raw(0),
            "com.example.tool",
            &CancellationToken::new(),
        )
        .expect("read-only package permission report");
    let partial_report = fixture
        .service
        .read_application_permissions(
            AndroidUserId::from_raw(0),
            "com.example.tool",
            &CancellationToken::new(),
        )
        .expect("second package read reuses fresh profile context");
    let limited_report = fixture
        .service
        .read_application_permissions(
            AndroidUserId::from_raw(0),
            "com.example.tool",
            &CancellationToken::new(),
        )
        .expect("one oversized section does not discard independent successful probes");
    assert_eq!(report.device_id, snapshot.devices[0].id);
    assert_eq!(report.session_revision, snapshot.revision);
    assert_eq!(report.user_id, AndroidUserId::from_raw(0));
    assert_eq!(report.package_id, "com.example.tool");
    assert_eq!(report.completeness, PermissionReportCompleteness::Complete);
    assert!(report.diagnostics.iter().any(|diagnostic| {
        diagnostic.operation == PermissionProbeOperation::PackagePermissionDump
            && diagnostic.outcome == PermissionProbeOutcome::Available
            && diagnostic.response_bytes.is_some()
    }));
    assert_eq!(
        partial_report.completeness,
        PermissionReportCompleteness::Partial
    );
    assert!(
        partial_report
            .issues
            .contains(&sairtrace_core::permission::PermissionIssue::AppOpsAmbiguousRows)
    );
    assert!(
        partial_report
            .issues
            .contains(&sairtrace_core::permission::PermissionIssue::AppOpsMalformed)
    );
    let Observation::Available(partial_app_ops) = &partial_report.app_ops else {
        panic!("unambiguous AppOps rows remain available");
    };
    assert!(partial_app_ops.iter().any(|operation| {
        operation.identifier.eq_ignore_ascii_case("CAMERA") && operation.mode == AppOpsMode::Unknown
    }));
    assert!(partial_app_ops.iter().any(|operation| {
        operation.identifier.eq_ignore_ascii_case("READ_CONTACTS")
            && operation.mode == AppOpsMode::Allowed
    }));
    assert!(partial_report.diagnostics.iter().any(|diagnostic| {
        diagnostic.operation == PermissionProbeOperation::AppOpsQuery
            && diagnostic.outcome == PermissionProbeOutcome::PartiallyParsed
            && diagnostic.ambiguous_rows == 1
            && diagnostic.malformed_rows == 2
    }));
    assert_eq!(
        limited_report.completeness,
        PermissionReportCompleteness::Partial
    );
    assert_eq!(limited_report.permissions, Observation::Unavailable);
    assert!(matches!(limited_report.app_ops, Observation::Available(_)));
    assert!(limited_report.diagnostics.iter().any(|diagnostic| {
        diagnostic.operation == PermissionProbeOperation::PackagePermissionDump
            && diagnostic.outcome == PermissionProbeOutcome::ResponseLimitExceeded
            && diagnostic.response_bytes.is_none()
    }));
    let Observation::Available(permissions) = &report.permissions else {
        panic!("package permission source should be available");
    };
    let contacts = permissions
        .iter()
        .find(|permission| permission.identifier == "android.permission.READ_CONTACTS")
        .expect("requested permission row");
    assert_eq!(contacts.request_state, PermissionRequestState::Requested);
    assert_eq!(contacts.grant_state, PermissionGrantState::Denied);
    let access = |kind| {
        report
            .special_access
            .iter()
            .find(|item| item.kind == kind)
            .expect("special access row")
    };
    assert_eq!(
        access(SpecialAccessKind::Overlay).state,
        Observation::Available(SpecialAccessState::Enabled)
    );
    assert_eq!(
        access(SpecialAccessKind::Accessibility).state,
        Observation::Available(SpecialAccessState::Enabled)
    );
    assert_eq!(
        access(SpecialAccessKind::DeviceAdministrator).state,
        Observation::Available(SpecialAccessState::Enabled)
    );
    assert_eq!(
        access(SpecialAccessKind::NotificationListener).state,
        Observation::Available(SpecialAccessState::NotEnabled)
    );
    assert_eq!(
        access(SpecialAccessKind::UsageAccess).state,
        Observation::Available(SpecialAccessState::NotEnabled)
    );
    assert_eq!(
        access(SpecialAccessKind::UnknownApplicationInstall).state,
        Observation::Available(SpecialAccessState::DefaultMode)
    );
    assert_eq!(
        access(SpecialAccessKind::Vpn).state,
        Observation::Available(SpecialAccessState::Configured)
    );
    assert_eq!(
        access(SpecialAccessKind::BatteryOptimizationExemption).state,
        Observation::Available(SpecialAccessState::Exempt)
    );
    assert_eq!(
        access(SpecialAccessKind::BatteryOptimizationExemption).evidence[0].scope,
        PermissionEvidenceScope::DeviceWide
    );
    assert!(matches!(
        &report.app_ops,
        Observation::Available(operations)
            if operations.iter().any(|operation| operation.mode == AppOpsMode::Default)
    ));

    let operations = fixture.executor.operations();
    assert!(
        operations.contains(&RecordedOperation::DumpApplicationPermissions {
            serial: "USB-A".into(),
            transport_id: "5".into(),
            package_id: "com.example.tool".into(),
        })
    );
    assert!(
        operations.contains(&RecordedOperation::ReadApplicationAppOps {
            serial: "USB-A".into(),
            transport_id: "5".into(),
            user_id: 0,
            package_id: "com.example.tool".into(),
        })
    );
    assert!(operations.contains(&RecordedOperation::ReadSecureSetting {
        serial: "USB-A".into(),
        transport_id: "5".into(),
        user_id: 0,
        key: SecureSettingKey::EnabledAccessibilityServices,
    }));
    assert!(operations.contains(&RecordedOperation::DumpDevicePolicy {
        serial: "USB-A".into(),
        transport_id: "5".into(),
    }));
    assert!(operations.contains(&RecordedOperation::DumpDeviceIdle {
        serial: "USB-A".into(),
        transport_id: "5".into(),
    }));
    assert_eq!(
        operations
            .iter()
            .filter(|operation| matches!(operation, RecordedOperation::ReadSecureSetting { .. }))
            .count(),
        3,
        "the three profile settings should be read once and reused for the second package read"
    );
    assert_eq!(
        operations
            .iter()
            .filter(|operation| matches!(operation, RecordedOperation::DumpDevicePolicy { .. }))
            .count(),
        1
    );
    assert_eq!(
        operations
            .iter()
            .filter(|operation| matches!(operation, RecordedOperation::DumpDeviceIdle { .. }))
            .count(),
        1
    );
}

#[test]
fn unsupported_appops_is_explicit_and_never_converted_to_denied() {
    use sairtrace_core::permission::{
        PermissionIssue, PermissionReportCompleteness, SpecialAccessKind, SpecialAccessState,
    };

    let present = device_list_reply("USB-A device transport_id:5 model:Authorized_Test_Device\n");
    let mut replies = metadata_inventory_replies(&present);
    replies.extend([
        version_reply(),
        present.clone(),
        reply("Users:\n UserInfo{0:Owner:13} running\n"),
        reply(
            "Package [com.example.tool] (abc):\n  requested permissions:\n    android.permission.INTERNET\n",
        ),
        failed_reply("Unknown command: appops\n"),
        reply("null\n"),
        reply("null\n"),
        reply("Enabled Device Admins (User 0, provisioningState: 0):\n"),
        reply("null\n"),
        reply("Whitelist system apps:\ncom.android.system\nWhitelist user apps:\ncom.example.user\n"),
        present.clone(),
    ]);
    let fixture = service_with(replies);
    let snapshot = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("refresh device");
    fixture
        .service
        .select(snapshot.devices[0].id, snapshot.revision, true)
        .expect("select authorized device");
    fixture
        .service
        .read_application_inventory(AndroidUserId::from_raw(0), &CancellationToken::new())
        .expect("inventory establishes selected package identity");

    let report = fixture
        .service
        .read_application_permissions(
            AndroidUserId::from_raw(0),
            "com.example.tool",
            &CancellationToken::new(),
        )
        .expect("unsupported AppOps remains a partial report");
    assert_eq!(report.app_ops, Observation::Unsupported);
    assert_eq!(report.completeness, PermissionReportCompleteness::Partial);
    assert!(report.issues.contains(&PermissionIssue::AppOpsUnsupported));
    let overlay = report
        .special_access
        .iter()
        .find(|item| item.kind == SpecialAccessKind::Overlay)
        .expect("overlay row");
    assert_eq!(overlay.state, Observation::Unsupported);
    assert_ne!(
        overlay.state,
        Observation::Available(SpecialAccessState::Denied)
    );
}

#[test]
fn permission_report_is_discarded_when_transport_session_changes_during_read() {
    let present = device_list_reply("USB-A device transport_id:5 model:Authorized_Test_Device\n");
    let mut replies = metadata_inventory_replies(&present);
    replies.extend([
        version_reply(),
        present.clone(),
        reply("Users:\n UserInfo{0:Owner:13} running\n"),
        reply(
            "Package [com.example.tool] (abc):\n  requested permissions:\n    android.permission.INTERNET\n",
        ),
        reply("No operations.\n"),
        reply("null\n"),
        reply("null\n"),
        reply("Enabled Device Admins (User 0, provisioningState: 0):\n"),
        reply("null\n"),
        reply("Whitelist system apps:\ncom.android.system\nWhitelist user apps:\ncom.example.user\n"),
        device_list_reply("USB-A device transport_id:6 model:Authorized_Test_Device\n"),
    ]);
    let fixture = service_with(replies);
    let snapshot = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("refresh device");
    fixture
        .service
        .select(snapshot.devices[0].id, snapshot.revision, true)
        .expect("select authorized device");
    fixture
        .service
        .read_application_inventory(AndroidUserId::from_raw(0), &CancellationToken::new())
        .expect("inventory establishes selected package identity");

    assert_eq!(
        fixture
            .service
            .read_application_permissions(
                AndroidUserId::from_raw(0),
                "com.example.tool",
                &CancellationToken::new(),
            )
            .expect_err("session changed during permission read")
            .code,
        DeviceErrorCode::SelectionExpired
    );
}

#[test]
fn cancelled_permission_read_does_not_start_or_retarget_adb() {
    let present = device_list_reply("USB-A device transport_id:5 model:Authorized_Test_Device\n");
    let fixture = service_with(metadata_inventory_replies(&present));
    let snapshot = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("refresh device");
    fixture
        .service
        .select(snapshot.devices[0].id, snapshot.revision, true)
        .expect("select authorized device");
    fixture
        .service
        .read_application_inventory(AndroidUserId::from_raw(0), &CancellationToken::new())
        .expect("inventory establishes selected package identity");

    let operations_before_cancellation = fixture.executor.operations();
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    assert_eq!(
        fixture
            .service
            .read_application_permissions(
                AndroidUserId::from_raw(0),
                "com.example.tool",
                &cancellation,
            )
            .expect_err("cancelled permission report")
            .code,
        DeviceErrorCode::Cancelled
    );
    assert_eq!(
        fixture.executor.operations(),
        operations_before_cancellation
    );
}

#[test]
fn inventory_discards_results_when_the_selected_transport_session_changes() {
    let present = device_list_reply("USB-A device transport_id:5 model:Authorized_Test_Device\n");
    let fixture = service_with([
        version_reply(),
        present.clone(),
        version_reply(),
        present.clone(),
        reply("Users:\n UserInfo{0:Owner:13} running\n"),
        reply("package:com.example.tool versionCode:1 installer=null uid:10123\n"),
        reply(
            "Packages:\n  Package [com.example.tool] (abc):\n    versionName=1\n    flags=[ HAS_CODE ]\n",
        ),
        reply("com.example.tool/.MainActivity\n"),
        device_list_reply("USB-A device transport_id:6 model:Authorized_Test_Device\n"),
    ]);
    let snapshot = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("refresh device");
    fixture
        .service
        .select(snapshot.devices[0].id, snapshot.revision, true)
        .expect("select device");

    assert_eq!(
        fixture
            .service
            .read_application_inventory(AndroidUserId::from_raw(0), &CancellationToken::new())
            .expect_err("disconnected transport invalidates inventory")
            .code,
        DeviceErrorCode::SelectionExpired
    );
    assert_eq!(
        fixture
            .service
            .read_application_inventory(AndroidUserId::from_raw(0), &CancellationToken::new())
            .expect_err("stale selection is not reusable")
            .code,
        DeviceErrorCode::SelectionRequired
    );
}

#[test]
fn missing_batched_metadata_is_reported_as_partial_with_unknown_fields() {
    use sairtrace_core::application::{
        ApplicationEnabledState, ApplicationKind, InventoryCompleteness, InventoryIssue,
        LauncherVisibility, Observation,
    };

    let devices = device_list_reply("USB-A device transport_id:5 model:Authorized_Test_Device\n");
    let fixture = service_with([
        version_reply(),
        devices.clone(),
        version_reply(),
        devices.clone(),
        reply("Users:\n UserInfo{0:Owner:13} running\n"),
        reply("package:com.example.tool versionCode:1 installer=null uid:10123\n"),
        failed_reply("device-private package diagnostics omitted\n"),
        reply("com.example.tool/.MainActivity\n"),
        devices,
    ]);
    let snapshot = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("refresh device");
    fixture
        .service
        .select(snapshot.devices[0].id, snapshot.revision, true)
        .expect("select device");

    let inventory = fixture
        .service
        .read_application_inventory(AndroidUserId::from_raw(0), &CancellationToken::new())
        .expect("basic package list remains usable");
    let app = &inventory.applications[0];
    assert_eq!(inventory.completeness, InventoryCompleteness::Partial);
    assert!(
        inventory
            .issues
            .contains(&InventoryIssue::PackageDetailsUnavailable)
    );
    assert_eq!(app.version_name, Observation::Unknown);
    assert_eq!(app.kind, ApplicationKind::Unknown);
    assert_eq!(app.enabled_state, ApplicationEnabledState::Unknown);
    assert_eq!(app.launcher_visibility, LauncherVisibility::Visible);
    assert_eq!(inventory.diagnostics.len(), 1);
    assert_eq!(
        inventory.diagnostics[0].operation,
        Some(sairtrace_core::device::DeviceOperationKind::DumpPackages)
    );
    assert_eq!(
        inventory.diagnostics[0].stage,
        Some(sairtrace_core::device::DeviceOperationStage::InventoryRead)
    );
    assert_eq!(inventory.diagnostics[0].exit_code, Some(1));
    assert_eq!(
        inventory.diagnostics[0].output_stream,
        Some(sairtrace_core::device::DeviceOutputStream::Stdout)
    );
    assert_eq!(inventory.diagnostics[0].observed_bytes, Some(43));
}

#[test]
fn cancelled_inventory_does_not_start_or_retarget_any_adb_request() {
    let fixture = service_with([
        version_reply(),
        device_list_reply("USB-A device transport_id:5 model:Authorized_Test_Device\n"),
    ]);
    let snapshot = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("refresh device");
    fixture
        .service
        .select(snapshot.devices[0].id, snapshot.revision, true)
        .expect("select device");
    let cancellation = CancellationToken::new();
    cancellation.cancel();

    assert_eq!(
        fixture
            .service
            .read_application_inventory(AndroidUserId::from_raw(0), &cancellation)
            .expect_err("cancellation must stop inventory before execution")
            .code,
        DeviceErrorCode::Cancelled
    );
    assert_eq!(
        fixture.executor.operations(),
        vec![RecordedOperation::Version, RecordedOperation::ListDevices]
    );
}

fn metadata_inventory_replies(present: &Reply) -> Vec<Reply> {
    vec![
        version_reply(),
        present.clone(),
        version_reply(),
        present.clone(),
        reply("Users:\n UserInfo{0:Owner:13} running\n"),
        reply("package:com.example.tool versionCode:42 installer=null uid:10123\n"),
        reply(
            "Packages:\n  Package [com.example.tool] (abc):\n    versionName=1.2.3\n    flags=[ HAS_CODE ]\n    lastUpdateTime=2024-01-01 00:00:00\n    User 0: installed=true enabled=0\n",
        ),
        reply("com.example.tool/.MainActivity\n"),
        present.clone(),
    ]
}

#[test]
fn metadata_size_estimate_is_read_only_profile_bound_and_selects_only_base_and_locale_split() {
    let present = device_list_reply("USB-A device transport_id:5 model:Authorized_Test_Device\n");
    let mut replies = metadata_inventory_replies(&present);
    replies.extend([
        version_reply(),
        present.clone(),
        reply("Users:\n UserInfo{0:Owner:13} running\n"),
        reply("package:/data/app/~~safe/com.example.tool/base.apk\npackage:/data/app/~~safe/com.example.tool/split_config.en.apk\npackage:/data/app/~~safe/com.example.tool/split_config.arm64_v8a.apk\n"),
        reply("230592792\n31457280\n"),
        present,
    ]);
    let fixture = service_with_fake_apk(replies);
    let snapshot = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("device refresh");
    fixture
        .service
        .select(snapshot.devices[0].id, snapshot.revision, true)
        .expect("select authorized device");
    fixture
        .service
        .read_application_inventory(AndroidUserId::from_raw(0), &CancellationToken::new())
        .expect("inventory establishes package identity");

    let estimated = fixture
        .service
        .estimate_metadata_transfer_bytes(
            AndroidUserId::from_raw(0),
            "com.example.tool",
            "en-US",
            &CancellationToken::new(),
        )
        .expect("selected profile APK size estimate");
    assert_eq!(estimated, 262_050_072);
    let operations = fixture.executor.operations();
    assert!(operations.contains(&RecordedOperation::EstimateApkSizes {
        serial: "USB-A".into(),
        transport_id: "5".into(),
        paths: vec![
            "/data/app/~~safe/com.example.tool/base.apk".into(),
            "/data/app/~~safe/com.example.tool/split_config.en.apk".into(),
        ],
    }));
    assert!(
        !operations
            .iter()
            .any(|operation| matches!(operation, RecordedOperation::ReadApk { .. })),
        "size preflight must not transfer APK contents"
    );
    assert!(operations.iter().all(|operation| match operation {
        RecordedOperation::EstimateApkSizes {
            serial,
            transport_id,
            ..
        } => serial == "USB-A" && transport_id == "5",
        _ => true,
    }));
}

#[test]
fn apk_metadata_uses_the_selected_device_profile_and_caches_only_session_bound_results() {
    let present = device_list_reply("USB-A device transport_id:5 model:Authorized_Test_Device\n");
    let mut replies = metadata_inventory_replies(&present);
    replies.extend([
        version_reply(),
        present.clone(),
        reply("Users:\n UserInfo{0:Owner:13} running\n"),
        reply("package:/data/app/~~safe/com.example.tool/base.apk\npackage:/data/app/~~safe/com.example.tool/split_config.en.apk\npackage:/data/app/~~safe/com.example.tool/split_config.arm64_v8a.apk\npackage:/data/app/~~safe/com.example.tool/split_config.xxhd.apk\n"),
        Reply {
            stdout: b"synthetic APK fixture".to_vec(),
            stderr: Vec::new(),
            success: true,
            exit_code: Some(0),
        },
        present.clone(),
        version_reply(),
        present.clone(),
        reply("Users:\n UserInfo{0:Owner:13} running\n"),
        present,
    ]);
    let fixture = service_with_fake_apk(replies);
    let snapshot = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("device refresh");
    fixture
        .service
        .select(snapshot.devices[0].id, snapshot.revision, true)
        .expect("select authorized device");
    fixture
        .service
        .read_application_inventory(AndroidUserId::from_raw(0), &CancellationToken::new())
        .expect("inventory establishes the package identity");

    let first = fixture
        .service
        .read_application_metadata(
            AndroidUserId::from_raw(0),
            "com.example.tool",
            "en-US",
            &CancellationToken::new(),
        )
        .expect("metadata for the selected profile");
    assert_eq!(first.device_id, snapshot.devices[0].id);
    assert_eq!(first.session_revision, snapshot.revision);
    assert_eq!(first.selected_locale, "en-US");
    assert_eq!(first.labels[0].value.as_deref(), Some("Example Tool"));
    assert_eq!(first.manifest.version_code, Observation::Available(42));
    assert_eq!(first.icon.state, ApplicationIconState::Unavailable);
    assert_eq!(
        first.warnings[0].code,
        ApplicationMetadataWarningCode::IconFrameworkResourceUnavailable
    );
    assert_eq!(
        first.manifest.split_names,
        ["config.arm64_v8a", "config.en", "config.xxhd"]
    );

    let second = fixture
        .service
        .read_application_metadata(
            AndroidUserId::from_raw(0),
            "com.example.tool",
            "fr",
            &CancellationToken::new(),
        )
        .expect("cached metadata remains bound to the same session and identity");
    assert_eq!(second.selected_locale, "fr");
    assert_eq!(
        second
            .labels
            .iter()
            .find(|label| label.locale == "fr")
            .and_then(|label| label.value.as_deref()),
        Some("Outil exemple")
    );
    assert_eq!(first.selected_locale, "en-US");
    let operations = fixture.executor.operations();
    assert!(operations.contains(&RecordedOperation::ResolveApkPaths {
        serial: "USB-A".into(),
        transport_id: "5".into(),
        user_id: 0,
        package_id: "com.example.tool".into(),
    }));
    assert_eq!(
        operations
            .iter()
            .filter(|operation| matches!(operation, RecordedOperation::ReadApk { .. }))
            .count(),
        1,
        "the second read should use the bounded metadata cache"
    );
    assert!(operations.iter().all(|operation| match operation {
        RecordedOperation::ResolveApkPaths {
            serial,
            transport_id,
            ..
        }
        | RecordedOperation::ReadApk {
            serial,
            transport_id,
            ..
        } => serial == "USB-A" && transport_id == "5",
        _ => true,
    }));
}

#[test]
fn apk_path_output_is_validated_before_any_remote_cat_operation() {
    let present = device_list_reply("USB-A device transport_id:5 model:Authorized_Test_Device\n");
    let mut replies = metadata_inventory_replies(&present);
    replies.extend([
        version_reply(),
        present,
        reply("Users:\n UserInfo{0:Owner:13} running\n"),
        reply("package:/data/app/../../data/local/tmp/foreign.apk\n"),
    ]);
    let fixture = service_with_fake_apk(replies);
    let snapshot = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("device refresh");
    fixture
        .service
        .select(snapshot.devices[0].id, snapshot.revision, true)
        .expect("select device");
    fixture
        .service
        .read_application_inventory(AndroidUserId::from_raw(0), &CancellationToken::new())
        .expect("inventory");

    let error = fixture
        .service
        .read_application_metadata(
            AndroidUserId::from_raw(0),
            "com.example.tool",
            "en-US",
            &CancellationToken::new(),
        )
        .expect_err("untrusted package-manager path is rejected");
    assert_eq!(error.code, DeviceErrorCode::MalformedResponse);
    assert!(
        !fixture
            .executor
            .operations()
            .iter()
            .any(|operation| matches!(operation, RecordedOperation::ReadApk { .. }))
    );
}

#[test]
fn apk_metadata_cannot_survive_a_transport_session_change_during_transfer() {
    let present = device_list_reply("USB-A device transport_id:5 model:Authorized_Test_Device\n");
    let mut replies = metadata_inventory_replies(&present);
    replies.extend([
        version_reply(),
        present,
        reply("Users:\n UserInfo{0:Owner:13} running\n"),
        reply("package:/data/app/~~safe/com.example.tool/base.apk\n"),
        Reply {
            stdout: b"synthetic APK fixture".to_vec(),
            stderr: Vec::new(),
            success: true,
            exit_code: Some(0),
        },
        device_list_reply("USB-A device transport_id:6 model:Authorized_Test_Device\n"),
    ]);
    let fixture = service_with_fake_apk(replies);
    let snapshot = fixture
        .service
        .refresh(&CancellationToken::new())
        .expect("device refresh");
    fixture
        .service
        .select(snapshot.devices[0].id, snapshot.revision, true)
        .expect("select device");
    fixture
        .service
        .read_application_inventory(AndroidUserId::from_raw(0), &CancellationToken::new())
        .expect("inventory");

    assert_eq!(
        fixture
            .service
            .read_application_metadata(
                AndroidUserId::from_raw(0),
                "com.example.tool",
                "en-US",
                &CancellationToken::new(),
            )
            .expect_err("session is checked after metadata extraction")
            .code,
        DeviceErrorCode::SelectionExpired
    );
    assert_eq!(
        fixture
            .service
            .read_application_metadata(
                AndroidUserId::from_raw(0),
                "com.example.tool",
                "en-US",
                &CancellationToken::new(),
            )
            .expect_err("expired session is never reused")
            .code,
        DeviceErrorCode::SelectionRequired
    );
}
