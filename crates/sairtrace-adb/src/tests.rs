use std::{
    collections::VecDeque,
    fs,
    path::Path,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use sairtrace_core::device::{
    AdbToolSource, CancellationToken, DeviceError, DeviceErrorCode, DeviceService, DeviceState,
    DeviceTransport, MetadataField, MetadataUnavailableReason,
};

use crate::{
    discovery::SdkRoot,
    process::{AdbOperation, ProcessExecutor, ProcessOutput},
    service::AdbDeviceService,
};

#[derive(Clone)]
struct Reply {
    stdout: Vec<u8>,
    success: bool,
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
}

#[derive(Default)]
struct FakeExecutor {
    replies: Mutex<VecDeque<Reply>>,
    operations: Mutex<Vec<RecordedOperation>>,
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
        Ok(ProcessOutput {
            stdout: reply.stdout,
            success: reply.success,
        })
    }
}

fn reply(text: &str) -> Reply {
    Reply {
        stdout: text.as_bytes().to_vec(),
        success: true,
    }
}

fn failed_reply(text: &str) -> Reply {
    Reply {
        stdout: text.as_bytes().to_vec(),
        success: false,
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
    let service = AdbDeviceService::with_executor(
        Ok(vec![SdkRoot {
            path: sdk_root.clone(),
            source: AdbToolSource::AndroidSdkRoot,
        }]),
        executor.clone(),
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
