use std::{
    ffi::OsString,
    fs::OpenOptions,
    io::{self, Read, Write},
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use sairtrace_core::device::{
    CancellationToken, DeviceError, DeviceErrorCode, DeviceOperationKind, DeviceOutputStream,
};

const MAX_CONTROL_OUTPUT: usize = 64 * 1024;
const MAX_PACKAGE_LIST_OUTPUT: usize = 4 * 1024 * 1024;
const MAX_PACKAGE_DUMP_OUTPUT: usize = 16 * 1024 * 1024;
const MAX_LAUNCHER_OUTPUT: usize = 2 * 1024 * 1024;
const MAX_APK_PATH_OUTPUT: usize = 16 * 1024;
const MAX_APK_SIZE_OUTPUT: usize = 4 * 1024;
// A Galaxy A71 Chrome base APK measured 230,592,792 bytes. This bounded cap
// leaves room for that legitimate artifact while keeping each transfer finite.
pub(crate) const MAX_APK_OUTPUT: usize = 256 * 1024 * 1024;
// Bounded at 4 MiB after a legitimate Galaxy A71 Android 13 package dump measured 2.41 MiB.
const MAX_PERMISSION_PACKAGE_OUTPUT: usize = 4 * 1024 * 1024;
const MAX_PERMISSION_POLICY_OUTPUT: usize = 2 * 1024 * 1024;
const MAX_PERMISSION_IDLE_OUTPUT: usize = 1024 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SecureSettingKey {
    EnabledAccessibilityServices,
    EnabledNotificationListeners,
    AlwaysOnVpnApp,
}

impl SecureSettingKey {
    const fn as_str(self) -> &'static str {
        match self {
            Self::EnabledAccessibilityServices => "enabled_accessibility_services",
            Self::EnabledNotificationListeners => "enabled_notification_listeners",
            Self::AlwaysOnVpnApp => "always_on_vpn_app",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AdbOperation<'a> {
    Version,
    ListDevices,
    ReadProperty {
        serial: &'a str,
        transport_id: &'a str,
        property: &'static str,
    },
    ListUsers {
        serial: &'a str,
        transport_id: &'a str,
    },
    ListPackages {
        serial: &'a str,
        transport_id: &'a str,
        user_id: u32,
        include_installer: bool,
    },
    DumpPackages {
        serial: &'a str,
        transport_id: &'a str,
    },
    QueryLaunchers {
        serial: &'a str,
        transport_id: &'a str,
        user_id: u32,
    },
    ResolveApkPaths {
        serial: &'a str,
        transport_id: &'a str,
        user_id: u32,
        package_id: &'a str,
    },
    EstimateApkSizes {
        serial: &'a str,
        transport_id: &'a str,
        paths: &'a [String],
    },
    ReadApk {
        serial: &'a str,
        transport_id: &'a str,
        path: &'a str,
    },
    DumpApplicationPermissions {
        serial: &'a str,
        transport_id: &'a str,
        package_id: &'a str,
    },
    ReadApplicationAppOps {
        serial: &'a str,
        transport_id: &'a str,
        user_id: u32,
        package_id: &'a str,
    },
    ReadSecureSetting {
        serial: &'a str,
        transport_id: &'a str,
        user_id: u32,
        key: SecureSettingKey,
    },
    DumpDevicePolicy {
        serial: &'a str,
        transport_id: &'a str,
    },
    DumpDeviceIdle {
        serial: &'a str,
        transport_id: &'a str,
    },
}

impl AdbOperation<'_> {
    const fn diagnostic_kind(self) -> Option<DeviceOperationKind> {
        match self {
            Self::ListUsers { .. } => Some(DeviceOperationKind::ListUsers),
            Self::ListPackages {
                include_installer: true,
                ..
            } => Some(DeviceOperationKind::ListPackagesWithInstallerMetadata),
            Self::ListPackages { .. } => Some(DeviceOperationKind::ListPackages),
            Self::DumpPackages { .. } => Some(DeviceOperationKind::DumpPackages),
            Self::QueryLaunchers { .. } => Some(DeviceOperationKind::QueryLaunchers),
            Self::ResolveApkPaths { .. } => Some(DeviceOperationKind::ResolveApkPaths),
            Self::EstimateApkSizes { .. } => Some(DeviceOperationKind::EstimateApkSize),
            Self::ReadApk { .. } => Some(DeviceOperationKind::ReadApk),
            Self::DumpApplicationPermissions { .. } => {
                Some(DeviceOperationKind::DumpApplicationPermissions)
            }
            Self::ReadApplicationAppOps { .. } => Some(DeviceOperationKind::ReadApplicationAppOps),
            Self::ReadSecureSetting { .. } => Some(DeviceOperationKind::ReadSecureSetting),
            Self::DumpDevicePolicy { .. } => Some(DeviceOperationKind::DumpDevicePolicy),
            Self::DumpDeviceIdle { .. } => Some(DeviceOperationKind::DumpDeviceIdle),
            Self::Version | Self::ListDevices | Self::ReadProperty { .. } => None,
        }
    }

    fn arguments(self) -> Vec<OsString> {
        match self {
            Self::Version => vec![OsString::from("version")],
            Self::ListDevices => vec![OsString::from("devices"), OsString::from("-l")],
            Self::ReadProperty {
                serial,
                transport_id,
                property,
            } => vec![
                OsString::from("-s"),
                OsString::from(serial),
                OsString::from("-t"),
                OsString::from(transport_id),
                OsString::from("shell"),
                OsString::from("getprop"),
                OsString::from(property),
            ],
            Self::ListUsers {
                serial,
                transport_id,
            } => vec![
                OsString::from("-s"),
                OsString::from(serial),
                OsString::from("-t"),
                OsString::from(transport_id),
                OsString::from("shell"),
                OsString::from("pm"),
                OsString::from("list"),
                OsString::from("users"),
            ],
            Self::ListPackages {
                serial,
                transport_id,
                user_id,
                include_installer,
            } => {
                let mut arguments = vec![
                    OsString::from("-s"),
                    OsString::from(serial),
                    OsString::from("-t"),
                    OsString::from(transport_id),
                    OsString::from("shell"),
                    OsString::from("pm"),
                    OsString::from("list"),
                    OsString::from("packages"),
                    OsString::from("-U"),
                ];
                if include_installer {
                    arguments.push(OsString::from("-i"));
                }
                arguments.extend([
                    OsString::from("--show-versioncode"),
                    OsString::from("--user"),
                    OsString::from(user_id.to_string()),
                ]);
                arguments
            }
            Self::DumpPackages {
                serial,
                transport_id,
            } => vec![
                OsString::from("-s"),
                OsString::from(serial),
                OsString::from("-t"),
                OsString::from(transport_id),
                OsString::from("shell"),
                OsString::from("dumpsys"),
                OsString::from("package"),
            ],
            Self::QueryLaunchers {
                serial,
                transport_id,
                user_id,
            } => vec![
                OsString::from("-s"),
                OsString::from(serial),
                OsString::from("-t"),
                OsString::from(transport_id),
                OsString::from("shell"),
                OsString::from("cmd"),
                OsString::from("package"),
                OsString::from("query-activities"),
                OsString::from("--brief"),
                OsString::from("--components"),
                OsString::from("--user"),
                OsString::from(user_id.to_string()),
                OsString::from("-a"),
                OsString::from("android.intent.action.MAIN"),
                OsString::from("-c"),
                OsString::from("android.intent.category.LAUNCHER"),
            ],
            Self::ResolveApkPaths {
                serial,
                transport_id,
                user_id,
                package_id,
            } => vec![
                OsString::from("-s"),
                OsString::from(serial),
                OsString::from("-t"),
                OsString::from(transport_id),
                OsString::from("shell"),
                OsString::from("pm"),
                OsString::from("path"),
                OsString::from("--user"),
                OsString::from(user_id.to_string()),
                OsString::from(package_id),
            ],
            Self::EstimateApkSizes {
                serial,
                transport_id,
                paths,
            } => {
                let mut arguments = vec![
                    OsString::from("-s"),
                    OsString::from(serial),
                    OsString::from("-t"),
                    OsString::from(transport_id),
                    OsString::from("shell"),
                    OsString::from("stat"),
                    OsString::from("-c"),
                    OsString::from("%s"),
                ];
                arguments.extend(paths.iter().map(OsString::from));
                arguments
            }
            Self::ReadApk {
                serial,
                transport_id,
                path,
            } => vec![
                OsString::from("-s"),
                OsString::from(serial),
                OsString::from("-t"),
                OsString::from(transport_id),
                OsString::from("exec-out"),
                OsString::from("cat"),
                OsString::from(path),
            ],
            Self::DumpApplicationPermissions {
                serial,
                transport_id,
                package_id,
            } => vec![
                OsString::from("-s"),
                OsString::from(serial),
                OsString::from("-t"),
                OsString::from(transport_id),
                OsString::from("shell"),
                OsString::from("dumpsys"),
                OsString::from("package"),
                OsString::from(package_id),
            ],
            Self::ReadApplicationAppOps {
                serial,
                transport_id,
                user_id,
                package_id,
            } => vec![
                OsString::from("-s"),
                OsString::from(serial),
                OsString::from("-t"),
                OsString::from(transport_id),
                OsString::from("shell"),
                OsString::from("cmd"),
                OsString::from("appops"),
                OsString::from("get"),
                OsString::from("--user"),
                OsString::from(user_id.to_string()),
                OsString::from(package_id),
            ],
            Self::ReadSecureSetting {
                serial,
                transport_id,
                user_id,
                key,
            } => vec![
                OsString::from("-s"),
                OsString::from(serial),
                OsString::from("-t"),
                OsString::from(transport_id),
                OsString::from("shell"),
                OsString::from("settings"),
                OsString::from("--user"),
                OsString::from(user_id.to_string()),
                OsString::from("get"),
                OsString::from("secure"),
                OsString::from(key.as_str()),
            ],
            Self::DumpDevicePolicy {
                serial,
                transport_id,
            } => vec![
                OsString::from("-s"),
                OsString::from(serial),
                OsString::from("-t"),
                OsString::from(transport_id),
                OsString::from("shell"),
                OsString::from("dumpsys"),
                OsString::from("device_policy"),
            ],
            Self::DumpDeviceIdle {
                serial,
                transport_id,
            } => vec![
                OsString::from("-s"),
                OsString::from(serial),
                OsString::from("-t"),
                OsString::from(transport_id),
                OsString::from("shell"),
                OsString::from("dumpsys"),
                OsString::from("deviceidle"),
            ],
        }
    }

    pub(crate) const fn timeout(self) -> Duration {
        match self {
            Self::Version => Duration::from_secs(3),
            Self::ListDevices => Duration::from_secs(5),
            Self::ReadProperty { .. } => Duration::from_secs(4),
            Self::ListUsers { .. } => Duration::from_secs(8),
            Self::ListPackages { .. } => Duration::from_secs(20),
            Self::DumpPackages { .. } => Duration::from_secs(30),
            Self::QueryLaunchers { .. } => Duration::from_secs(20),
            Self::ResolveApkPaths { .. } => Duration::from_secs(15),
            Self::EstimateApkSizes { .. } => Duration::from_secs(5),
            Self::ReadApk { .. } => Duration::from_secs(45),
            Self::DumpApplicationPermissions { .. } => Duration::from_secs(15),
            Self::ReadApplicationAppOps { .. } => Duration::from_secs(8),
            Self::ReadSecureSetting { .. } => Duration::from_secs(5),
            Self::DumpDevicePolicy { .. } => Duration::from_secs(15),
            Self::DumpDeviceIdle { .. } => Duration::from_secs(8),
        }
    }

    pub(crate) const fn max_output_bytes(self) -> usize {
        match self {
            Self::Version
            | Self::ListDevices
            | Self::ReadProperty { .. }
            | Self::ListUsers { .. } => MAX_CONTROL_OUTPUT,
            Self::ListPackages { .. } => MAX_PACKAGE_LIST_OUTPUT,
            Self::DumpPackages { .. } => MAX_PACKAGE_DUMP_OUTPUT,
            Self::QueryLaunchers { .. } => MAX_LAUNCHER_OUTPUT,
            Self::ResolveApkPaths { .. } => MAX_APK_PATH_OUTPUT,
            Self::EstimateApkSizes { .. } => MAX_APK_SIZE_OUTPUT,
            Self::ReadApk { .. } => MAX_APK_OUTPUT,
            Self::DumpApplicationPermissions { .. } => MAX_PERMISSION_PACKAGE_OUTPUT,
            Self::ReadApplicationAppOps { .. } | Self::ReadSecureSetting { .. } => {
                MAX_CONTROL_OUTPUT
            }
            Self::DumpDevicePolicy { .. } => MAX_PERMISSION_POLICY_OUTPUT,
            Self::DumpDeviceIdle { .. } => MAX_PERMISSION_IDLE_OUTPUT,
        }
    }

    pub(crate) const fn max_stderr_bytes(self) -> usize {
        if matches!(self, Self::ReadApk { .. }) {
            MAX_CONTROL_OUTPUT
        } else {
            self.max_output_bytes()
        }
    }
}

#[derive(Debug)]
pub(crate) struct ProcessOutput {
    pub stdout: Vec<u8>,
    /// Captured only for bounded command-failure classification; never logged or returned over IPC.
    pub stderr: Vec<u8>,
    pub success: bool,
    pub exit_code: Option<i32>,
}

#[derive(Debug)]
pub(crate) struct StreamedOutput {
    pub observed_bytes: usize,
    pub success: bool,
}

pub(crate) trait ProcessExecutor: Send + Sync {
    fn run(
        &self,
        executable: &Path,
        operation: AdbOperation<'_>,
        cancellation: &CancellationToken,
    ) -> Result<ProcessOutput, DeviceError>;

    /// Stream a bounded APK response into the already-created private stage
    /// file. Test executors may use the default buffered adapter; the system
    /// executor overrides this path and never retains APK stdout in memory.
    fn run_to_file(
        &self,
        executable: &Path,
        operation: AdbOperation<'_>,
        destination: &Path,
        max_bytes: usize,
        cancellation: &CancellationToken,
    ) -> Result<StreamedOutput, DeviceError> {
        if !matches!(operation, AdbOperation::ReadApk { .. }) {
            return Err(DeviceError::new(DeviceErrorCode::Internal));
        }
        let output = self.run(executable, operation, cancellation)?;
        let limit = operation.max_output_bytes().min(max_bytes);
        if output.stdout.len() > limit {
            return Err(DeviceError::new(DeviceErrorCode::OutputLimitExceeded)
                .with_output_details(
                    operation
                        .diagnostic_kind()
                        .unwrap_or(DeviceOperationKind::ReadApk),
                    output.stdout.len().min(limit.saturating_add(1)),
                    limit,
                    DeviceOutputStream::Stdout,
                ));
        }
        let mut file = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(destination)
            .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?;
        file.write_all(&output.stdout)
            .and_then(|_| file.flush())
            .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?;
        Ok(StreamedOutput {
            observed_bytes: output.stdout.len(),
            success: output.success,
        })
    }
}

#[derive(Default)]
pub(crate) struct SystemProcessExecutor;

impl ProcessExecutor for SystemProcessExecutor {
    fn run(
        &self,
        executable: &Path,
        operation: AdbOperation<'_>,
        cancellation: &CancellationToken,
    ) -> Result<ProcessOutput, DeviceError> {
        if cancellation.is_cancelled() {
            return Err(DeviceError::new(if cancellation.is_timed_out() {
                DeviceErrorCode::TimedOut
            } else {
                DeviceErrorCode::Cancelled
            }));
        }

        run_child_with_limits(
            build_adb_command(executable, operation),
            operation.timeout(),
            operation.max_output_bytes(),
            operation.max_stderr_bytes(),
            operation.diagnostic_kind(),
            cancellation,
        )
    }

    fn run_to_file(
        &self,
        executable: &Path,
        operation: AdbOperation<'_>,
        destination: &Path,
        max_bytes: usize,
        cancellation: &CancellationToken,
    ) -> Result<StreamedOutput, DeviceError> {
        if !matches!(operation, AdbOperation::ReadApk { .. }) {
            return Err(DeviceError::new(DeviceErrorCode::Internal));
        }
        if cancellation.is_cancelled() {
            return Err(DeviceError::new(if cancellation.is_timed_out() {
                DeviceErrorCode::TimedOut
            } else {
                DeviceErrorCode::Cancelled
            }));
        }
        run_child_to_file(
            build_adb_command(executable, operation),
            operation.timeout(),
            operation.max_output_bytes().min(max_bytes),
            MAX_CONTROL_OUTPUT,
            operation.diagnostic_kind(),
            destination,
            cancellation,
        )
    }
}

fn build_adb_command(executable: &Path, operation: AdbOperation<'_>) -> Command {
    let mut command = Command::new(executable);
    command.args(operation.arguments());
    command
        .env_remove("ANDROID_SERIAL")
        .env_remove("ADB_SERVER_SOCKET")
        .env_remove("ANDROID_ADB_SERVER_ADDRESS")
        .env_remove("ANDROID_ADB_SERVER_PORT");
    if let Some(parent) = executable.parent() {
        command.current_dir(parent);
    }
    command
}

#[cfg(test)]
fn run_child(
    command: Command,
    timeout: Duration,
    max_output_per_stream: usize,
    cancellation: &CancellationToken,
) -> Result<ProcessOutput, DeviceError> {
    run_child_with_limits(
        command,
        timeout,
        max_output_per_stream,
        max_output_per_stream,
        None,
        cancellation,
    )
}

fn run_child_with_limits(
    mut command: Command,
    timeout: Duration,
    stdout_limit: usize,
    stderr_limit: usize,
    diagnostic_operation: Option<DeviceOperationKind>,
    cancellation: &CancellationToken,
) -> Result<ProcessOutput, DeviceError> {
    if cancellation.is_cancelled() {
        return Err(DeviceError::new(if cancellation.is_timed_out() {
            DeviceErrorCode::TimedOut
        } else {
            DeviceErrorCode::Cancelled
        }));
    }

    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|_| DeviceError::new(DeviceErrorCode::InvalidAdbExecutable))?;
    let Some(stdout) = child.stdout.take() else {
        let _ = terminate(&mut child);
        return Err(DeviceError::new(DeviceErrorCode::Internal));
    };
    let Some(stderr) = child.stderr.take() else {
        let _ = terminate(&mut child);
        return Err(DeviceError::new(DeviceErrorCode::Internal));
    };

    let output_exceeded = Arc::new(AtomicBool::new(false));
    let stdout_exceeded = Arc::clone(&output_exceeded);
    let stdout_thread = thread::spawn(move || read_bounded(stdout, stdout_limit, stdout_exceeded));
    let stderr_exceeded = Arc::clone(&output_exceeded);
    let stderr_thread = thread::spawn(move || read_bounded(stderr, stderr_limit, stderr_exceeded));

    let started_at = Instant::now();
    let (status, forced_error) = loop {
        if cancellation.is_cancelled() {
            let code = if cancellation.is_timed_out() {
                DeviceErrorCode::TimedOut
            } else {
                DeviceErrorCode::Cancelled
            };
            break (terminate(&mut child), Some(code));
        }
        if started_at.elapsed() >= timeout {
            break (terminate(&mut child), Some(DeviceErrorCode::TimedOut));
        }
        if output_exceeded.load(Ordering::SeqCst) {
            break (
                terminate(&mut child),
                Some(DeviceErrorCode::OutputLimitExceeded),
            );
        }

        match child.try_wait() {
            Ok(Some(status)) => break (Ok(status), None),
            Ok(None) => thread::sleep(POLL_INTERVAL),
            Err(_) => {
                let _ = terminate(&mut child);
                break (Err(()), Some(DeviceErrorCode::Internal));
            }
        }
    };

    if let Some(code) = forced_error {
        let stdout = stdout_thread.join().ok().and_then(Result::ok);
        let stderr = stderr_thread.join().ok().and_then(Result::ok);
        if code == DeviceErrorCode::OutputLimitExceeded
            && let Some(operation) = diagnostic_operation
        {
            let exceeded = stdout
                .as_ref()
                .filter(|output| output.exceeded)
                .map(|output| {
                    (
                        output.observed_bytes,
                        output.limit_bytes,
                        DeviceOutputStream::Stdout,
                    )
                })
                .or_else(|| {
                    stderr
                        .as_ref()
                        .filter(|output| output.exceeded)
                        .map(|output| {
                            (
                                output.observed_bytes,
                                output.limit_bytes,
                                DeviceOutputStream::Stderr,
                            )
                        })
                });
            if let Some((observed_bytes, limit_bytes, stream)) = exceeded {
                return Err(DeviceError::new(code).with_output_details(
                    operation,
                    observed_bytes,
                    limit_bytes,
                    stream,
                ));
            }
        }
        return Err(DeviceError::new(code));
    }

    let stdout = stdout_thread
        .join()
        .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?
        .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?
        .bytes;
    let stderr = stderr_thread
        .join()
        .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?
        .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?
        .bytes;
    let status = status.map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?;
    let exit_code = status.code();
    Ok(ProcessOutput {
        stdout,
        stderr,
        success: status.success(),
        exit_code,
    })
}

fn run_child_to_file(
    mut command: Command,
    timeout: Duration,
    stdout_limit: usize,
    stderr_limit: usize,
    diagnostic_operation: Option<DeviceOperationKind>,
    destination: &Path,
    cancellation: &CancellationToken,
) -> Result<StreamedOutput, DeviceError> {
    if cancellation.is_cancelled() {
        return Err(DeviceError::new(if cancellation.is_timed_out() {
            DeviceErrorCode::TimedOut
        } else {
            DeviceErrorCode::Cancelled
        }));
    }
    let destination_file = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(destination)
        .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|_| DeviceError::new(DeviceErrorCode::InvalidAdbExecutable))?;
    let Some(stdout) = child.stdout.take() else {
        let _ = terminate(&mut child);
        return Err(DeviceError::new(DeviceErrorCode::Internal));
    };
    let Some(stderr) = child.stderr.take() else {
        let _ = terminate(&mut child);
        return Err(DeviceError::new(DeviceErrorCode::Internal));
    };

    let output_exceeded = Arc::new(AtomicBool::new(false));
    let stdout_exceeded = Arc::clone(&output_exceeded);
    let stdout_thread = thread::spawn(move || {
        read_bounded_to_file(stdout, destination_file, stdout_limit, stdout_exceeded)
    });
    let stderr_exceeded = Arc::clone(&output_exceeded);
    let stderr_thread = thread::spawn(move || read_bounded(stderr, stderr_limit, stderr_exceeded));

    let started_at = Instant::now();
    let (status, forced_error) = loop {
        if cancellation.is_cancelled() {
            let code = if cancellation.is_timed_out() {
                DeviceErrorCode::TimedOut
            } else {
                DeviceErrorCode::Cancelled
            };
            break (terminate(&mut child), Some(code));
        }
        if started_at.elapsed() >= timeout {
            break (terminate(&mut child), Some(DeviceErrorCode::TimedOut));
        }
        if output_exceeded.load(Ordering::SeqCst) {
            break (
                terminate(&mut child),
                Some(DeviceErrorCode::OutputLimitExceeded),
            );
        }
        match child.try_wait() {
            Ok(Some(status)) => break (Ok(status), None),
            Ok(None) => thread::sleep(POLL_INTERVAL),
            Err(_) => {
                let _ = terminate(&mut child);
                break (Err(()), Some(DeviceErrorCode::Internal));
            }
        }
    };

    if let Some(code) = forced_error {
        let stdout = stdout_thread.join().ok().and_then(Result::ok);
        let stderr = stderr_thread.join().ok().and_then(Result::ok);
        if code == DeviceErrorCode::OutputLimitExceeded
            && let Some(operation) = diagnostic_operation
        {
            let exceeded = stdout
                .as_ref()
                .filter(|output| output.exceeded)
                .map(|output| {
                    (
                        output.observed_bytes,
                        output.limit_bytes,
                        DeviceOutputStream::Stdout,
                    )
                })
                .or_else(|| {
                    stderr
                        .as_ref()
                        .filter(|output| output.exceeded)
                        .map(|output| {
                            (
                                output.observed_bytes,
                                output.limit_bytes,
                                DeviceOutputStream::Stderr,
                            )
                        })
                });
            if let Some((observed_bytes, limit_bytes, stream)) = exceeded {
                return Err(DeviceError::new(code).with_output_details(
                    operation,
                    observed_bytes,
                    limit_bytes,
                    stream,
                ));
            }
        }
        return Err(DeviceError::new(code));
    }

    let stdout = stdout_thread
        .join()
        .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?
        .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?;
    let _stderr = stderr_thread
        .join()
        .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?
        .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?;
    let status = status.map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?;
    Ok(StreamedOutput {
        observed_bytes: stdout.observed_bytes,
        success: status.success(),
    })
}

fn terminate(child: &mut Child) -> Result<ExitStatus, ()> {
    let _ = child.kill();
    child.wait().map_err(|_| ())
}

#[derive(Debug)]
struct BoundedFileOutput {
    observed_bytes: usize,
    limit_bytes: usize,
    exceeded: bool,
}

fn read_bounded_to_file<R: Read>(
    mut reader: R,
    mut file: std::fs::File,
    limit: usize,
    exceeded: Arc<AtomicBool>,
) -> io::Result<BoundedFileOutput> {
    let mut buffer = [0u8; 8192];
    let mut observed = 0usize;
    loop {
        let remaining = limit.saturating_sub(observed);
        let request = buffer.len().min(remaining.saturating_add(1)).max(1);
        let count = reader.read(&mut buffer[..request])?;
        if count == 0 {
            break;
        }
        let writable = count.min(remaining);
        file.write_all(&buffer[..writable])?;
        observed = observed.saturating_add(count);
        if count > remaining {
            file.flush()?;
            exceeded.store(true, Ordering::SeqCst);
            return Ok(BoundedFileOutput {
                observed_bytes: limit.saturating_add(1),
                limit_bytes: limit,
                exceeded: true,
            });
        }
    }
    file.flush()?;
    Ok(BoundedFileOutput {
        observed_bytes: observed,
        limit_bytes: limit,
        exceeded: false,
    })
}

struct BoundedOutput {
    bytes: Vec<u8>,
    observed_bytes: usize,
    limit_bytes: usize,
    exceeded: bool,
}

fn read_bounded<R: Read>(
    reader: R,
    limit: usize,
    exceeded: Arc<AtomicBool>,
) -> io::Result<BoundedOutput> {
    let read_limit = limit.saturating_add(1) as u64;
    let mut bytes = Vec::with_capacity(limit.min(8192));
    reader.take(read_limit).read_to_end(&mut bytes)?;
    let observed_bytes = bytes.len();
    let exceeded_limit = observed_bytes > limit;
    if exceeded_limit {
        exceeded.store(true, Ordering::SeqCst);
        bytes.truncate(limit);
    }
    Ok(BoundedOutput {
        bytes,
        observed_bytes,
        limit_bytes: limit,
        exceeded: exceeded_limit,
    })
}

#[cfg(test)]
mod tests {
    use std::{path::Path, process::Command, thread, time::Duration};

    use super::{
        AdbOperation, SecureSettingKey, build_adb_command, run_child, run_child_to_file,
        run_child_with_limits,
    };
    use sairtrace_core::device::{
        CancellationToken, DeviceErrorCode, DeviceOperationKind, DeviceOutputStream,
    };

    const CHILD_MODE: &str = "SAIRTRACE_ADB_PROCESS_TEST_MODE";

    #[test]
    fn read_property_arguments_pin_both_selected_serial_and_transport_session() {
        let arguments = AdbOperation::ReadProperty {
            serial: "USB-SERIAL-1",
            transport_id: "17",
            property: "ro.product.model",
        }
        .arguments()
        .into_iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>();

        assert_eq!(
            arguments,
            [
                "-s",
                "USB-SERIAL-1",
                "-t",
                "17",
                "shell",
                "getprop",
                "ro.product.model"
            ]
        );
    }

    #[test]
    fn application_inventory_uses_bounded_fixed_commands_and_numeric_users() {
        let list_arguments = AdbOperation::ListPackages {
            serial: "USB-SERIAL-1",
            transport_id: "17",
            user_id: 10,
            include_installer: true,
        }
        .arguments()
        .into_iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
        assert_eq!(
            list_arguments,
            [
                "-s",
                "USB-SERIAL-1",
                "-t",
                "17",
                "shell",
                "pm",
                "list",
                "packages",
                "-U",
                "-i",
                "--show-versioncode",
                "--user",
                "10",
            ]
        );

        let fallback_arguments = AdbOperation::ListPackages {
            serial: "USB-SERIAL-1",
            transport_id: "17",
            user_id: 10,
            include_installer: false,
        }
        .arguments()
        .into_iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
        assert_eq!(
            fallback_arguments,
            [
                "-s",
                "USB-SERIAL-1",
                "-t",
                "17",
                "shell",
                "pm",
                "list",
                "packages",
                "-U",
                "--show-versioncode",
                "--user",
                "10",
            ]
        );

        let launcher_arguments = AdbOperation::QueryLaunchers {
            serial: "USB-SERIAL-1",
            transport_id: "17",
            user_id: 10,
        }
        .arguments()
        .into_iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
        assert_eq!(
            launcher_arguments,
            [
                "-s",
                "USB-SERIAL-1",
                "-t",
                "17",
                "shell",
                "cmd",
                "package",
                "query-activities",
                "--brief",
                "--components",
                "--user",
                "10",
                "-a",
                "android.intent.action.MAIN",
                "-c",
                "android.intent.category.LAUNCHER",
            ]
        );
        assert_eq!(
            AdbOperation::DumpPackages {
                serial: "S",
                transport_id: "2"
            }
            .timeout(),
            Duration::from_secs(30)
        );
        assert_eq!(
            AdbOperation::DumpPackages {
                serial: "S",
                transport_id: "2"
            }
            .max_output_bytes(),
            16 * 1024 * 1024
        );
    }

    #[test]
    fn apk_operations_pin_the_session_and_use_only_validated_fixed_subcommands() {
        let paths = AdbOperation::ResolveApkPaths {
            serial: "USB-SERIAL-1",
            transport_id: "17",
            user_id: 10,
            package_id: "com.example.app",
        }
        .arguments()
        .into_iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
        assert_eq!(
            paths,
            [
                "-s",
                "USB-SERIAL-1",
                "-t",
                "17",
                "shell",
                "pm",
                "path",
                "--user",
                "10",
                "com.example.app",
            ]
        );

        let apk = AdbOperation::ReadApk {
            serial: "USB-SERIAL-1",
            transport_id: "17",
            path: "/data/app/~~safe/com.example.app/base.apk",
        }
        .arguments()
        .into_iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
        assert_eq!(
            apk,
            [
                "-s",
                "USB-SERIAL-1",
                "-t",
                "17",
                "exec-out",
                "cat",
                "/data/app/~~safe/com.example.app/base.apk",
            ]
        );
        assert_eq!(
            AdbOperation::ReadApk {
                serial: "S",
                transport_id: "2",
                path: "/data/app/a/base.apk"
            }
            .max_output_bytes(),
            256 * 1024 * 1024
        );
    }

    #[test]
    fn apk_size_preflight_is_pinned_bounded_and_uses_only_stat_for_validated_paths() {
        let paths = vec![
            "/data/app/~~safe/example/base.apk".to_owned(),
            "/data/app/~~safe/example/split_config.en.apk".to_owned(),
        ];
        let operation = AdbOperation::EstimateApkSizes {
            serial: "USB-SERIAL-1",
            transport_id: "17",
            paths: &paths,
        };
        let arguments = operation
            .arguments()
            .into_iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert_eq!(
            arguments,
            [
                "-s",
                "USB-SERIAL-1",
                "-t",
                "17",
                "shell",
                "stat",
                "-c",
                "%s",
                "/data/app/~~safe/example/base.apk",
                "/data/app/~~safe/example/split_config.en.apk",
            ]
        );
        assert_eq!(operation.timeout(), Duration::from_secs(5));
        assert_eq!(operation.max_output_bytes(), 4 * 1024);
        assert_eq!(
            operation.diagnostic_kind(),
            Some(DeviceOperationKind::EstimateApkSize)
        );
    }

    #[test]
    fn permission_operations_pin_target_scope_and_use_only_fixed_read_commands() {
        let dump = AdbOperation::DumpApplicationPermissions {
            serial: "USB-SERIAL-1",
            transport_id: "17",
            package_id: "com.example.app",
        };
        let appops = AdbOperation::ReadApplicationAppOps {
            serial: "USB-SERIAL-1",
            transport_id: "17",
            user_id: 10,
            package_id: "com.example.app",
        };
        let setting = AdbOperation::ReadSecureSetting {
            serial: "USB-SERIAL-1",
            transport_id: "17",
            user_id: 10,
            key: SecureSettingKey::EnabledAccessibilityServices,
        };
        let policy = AdbOperation::DumpDevicePolicy {
            serial: "USB-SERIAL-1",
            transport_id: "17",
        };
        let idle = AdbOperation::DumpDeviceIdle {
            serial: "USB-SERIAL-1",
            transport_id: "17",
        };
        let arguments = |operation: AdbOperation<'_>| {
            operation
                .arguments()
                .into_iter()
                .map(|argument| argument.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
        };

        assert_eq!(
            arguments(dump),
            [
                "-s",
                "USB-SERIAL-1",
                "-t",
                "17",
                "shell",
                "dumpsys",
                "package",
                "com.example.app"
            ]
        );
        assert_eq!(
            arguments(appops),
            [
                "-s",
                "USB-SERIAL-1",
                "-t",
                "17",
                "shell",
                "cmd",
                "appops",
                "get",
                "--user",
                "10",
                "com.example.app"
            ]
        );
        assert_eq!(
            arguments(setting),
            [
                "-s",
                "USB-SERIAL-1",
                "-t",
                "17",
                "shell",
                "settings",
                "--user",
                "10",
                "get",
                "secure",
                "enabled_accessibility_services"
            ]
        );
        assert_eq!(
            arguments(policy),
            [
                "-s",
                "USB-SERIAL-1",
                "-t",
                "17",
                "shell",
                "dumpsys",
                "device_policy"
            ]
        );
        assert_eq!(
            arguments(idle),
            [
                "-s",
                "USB-SERIAL-1",
                "-t",
                "17",
                "shell",
                "dumpsys",
                "deviceidle"
            ]
        );
        assert_eq!(dump.max_output_bytes(), 4 * 1024 * 1024);
        assert!(policy.max_output_bytes() <= 2 * 1024 * 1024);
        assert!(idle.max_output_bytes() <= 1024 * 1024);
    }

    #[test]
    fn adb_server_environment_cannot_redirect_requests_to_another_host_or_device() {
        let command = build_adb_command(
            Path::new("adb"),
            AdbOperation::ReadProperty {
                serial: "USB-SERIAL-1",
                transport_id: "17",
                property: "ro.product.model",
            },
        );
        let removed = command
            .get_envs()
            .filter(|&(_, value)| value.is_none())
            .map(|(key, _)| key.to_string_lossy().into_owned())
            .collect::<Vec<_>>();

        for variable in [
            "ANDROID_SERIAL",
            "ADB_SERVER_SOCKET",
            "ANDROID_ADB_SERVER_ADDRESS",
            "ANDROID_ADB_SERVER_PORT",
        ] {
            assert!(removed.iter().any(|candidate| candidate == variable));
        }
    }

    #[test]
    fn test_child_process() {
        match std::env::var(CHILD_MODE).as_deref() {
            Ok("sleep") => loop {
                thread::sleep(Duration::from_secs(1));
            },
            Ok("output") => print!("{}", "x".repeat(4096)),
            Ok("stderr") => eprint!("{}", "x".repeat(4096)),
            _ => {}
        }
    }

    fn child_command(mode: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().expect("test executable path"));
        command
            .args([
                "--exact",
                "process::tests::test_child_process",
                "--nocapture",
            ])
            .env(CHILD_MODE, mode);
        command
    }

    #[test]
    fn kills_child_after_timeout() {
        let result = run_child(
            child_command("sleep"),
            Duration::from_millis(100),
            4096,
            &CancellationToken::new(),
        );

        assert_eq!(
            result.expect_err("child should time out").code,
            DeviceErrorCode::TimedOut
        );
    }

    #[test]
    fn operation_deadline_kills_child_with_timeout_error() {
        let token = CancellationToken::new().with_timeout(Duration::from_millis(100));
        let result = run_child(child_command("sleep"), Duration::from_secs(5), 4096, &token);

        assert_eq!(
            result
                .expect_err("operation deadline should terminate the child")
                .code,
            DeviceErrorCode::TimedOut
        );
    }

    #[test]
    fn cancellation_kills_only_the_adb_client_child() {
        let token = CancellationToken::new();
        let child_token = token.clone();
        let handle = thread::spawn(move || {
            run_child(
                child_command("sleep"),
                Duration::from_secs(5),
                4096,
                &child_token,
            )
        });

        thread::sleep(Duration::from_millis(100));
        token.cancel();
        let error = handle
            .join()
            .expect("runner thread should finish")
            .expect_err("child should be cancelled");

        assert_eq!(error.code, DeviceErrorCode::Cancelled);
    }

    #[test]
    fn bounded_output_terminates_a_child_that_exceeds_the_limit() {
        let error = run_child_with_limits(
            child_command("output"),
            Duration::from_secs(3),
            1024,
            1024,
            Some(DeviceOperationKind::ReadApk),
            &CancellationToken::new(),
        )
        .expect_err("child output should exceed limit");

        assert_eq!(error.code, DeviceErrorCode::OutputLimitExceeded);
        assert_eq!(error.operation, Some(DeviceOperationKind::ReadApk));
        assert_eq!(error.observed_bytes, Some(1025));
        assert_eq!(error.limit_bytes, Some(1024));
        assert_eq!(error.output_stream, Some(DeviceOutputStream::Stdout));
    }

    #[test]
    fn apk_output_streams_to_file_and_stops_at_limit_plus_one() {
        let path = std::env::temp_dir().join(format!(
            "sairtrace-stream-test-{}-{:x}.apk",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock")
                .as_nanos()
        ));
        std::fs::File::create(&path).expect("test destination");
        let error = run_child_to_file(
            child_command("output"),
            Duration::from_secs(3),
            1024,
            1024,
            Some(DeviceOperationKind::ReadApk),
            &path,
            &CancellationToken::new(),
        )
        .expect_err("oversized APK output is stopped");
        assert_eq!(error.code, DeviceErrorCode::OutputLimitExceeded);
        assert_eq!(error.observed_bytes, Some(1025));
        assert_eq!(error.limit_bytes, Some(1024));
        assert_eq!(error.output_stream, Some(DeviceOutputStream::Stdout));
        assert_eq!(
            std::fs::metadata(&path).expect("partial stage").len(),
            1024,
            "the over-limit byte is counted but never written"
        );
        std::fs::remove_file(path).expect("remove test destination");
    }

    #[test]
    fn apk_stream_honors_a_smaller_remaining_request_budget() {
        let path = std::env::temp_dir().join(format!(
            "sairtrace-stream-budget-{}-{:x}.apk",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock")
                .as_nanos()
        ));
        std::fs::File::create(&path).expect("test destination");
        let error = run_child_to_file(
            child_command("output"),
            Duration::from_secs(3),
            16,
            1024,
            Some(DeviceOperationKind::ReadApk),
            &path,
            &CancellationToken::new(),
        )
        .expect_err("stream stops at the smaller aggregate remainder");
        assert_eq!(error.code, DeviceErrorCode::OutputLimitExceeded);
        assert_eq!(error.observed_bytes, Some(17));
        assert_eq!(error.limit_bytes, Some(16));
        assert_eq!(
            std::fs::metadata(&path).expect("partial stage").len(),
            16,
            "the over-budget byte is counted but never written"
        );
        std::fs::remove_file(path).expect("remove test destination");
    }

    #[test]
    fn apk_file_stream_preserves_timeout_and_cancellation_cleanup() {
        let make_path = || {
            std::env::temp_dir().join(format!(
                "sairtrace-stream-cancel-{}-{:x}.apk",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("system clock")
                    .as_nanos()
            ))
        };

        let timeout_path = make_path();
        std::fs::File::create(&timeout_path).expect("timeout destination");
        let timeout_error = run_child_to_file(
            child_command("sleep"),
            Duration::from_millis(100),
            4096,
            1024,
            Some(DeviceOperationKind::ReadApk),
            &timeout_path,
            &CancellationToken::new(),
        )
        .expect_err("stream timeout terminates the ADB child");
        assert_eq!(timeout_error.code, DeviceErrorCode::TimedOut);
        assert!(std::fs::metadata(&timeout_path).unwrap().len() <= 4096);
        std::fs::remove_file(timeout_path).expect("remove timeout destination");

        let cancellation_path = make_path();
        std::fs::File::create(&cancellation_path).expect("cancellation destination");
        let token = CancellationToken::new();
        let child_token = token.clone();
        let child_path = cancellation_path.clone();
        let handle = thread::spawn(move || {
            run_child_to_file(
                child_command("sleep"),
                Duration::from_secs(5),
                4096,
                1024,
                Some(DeviceOperationKind::ReadApk),
                &child_path,
                &child_token,
            )
        });
        thread::sleep(Duration::from_millis(100));
        token.cancel();
        let cancellation_error = handle
            .join()
            .expect("stream thread joins after child cancellation")
            .expect_err("cancelled stream returns an error");
        assert_eq!(cancellation_error.code, DeviceErrorCode::Cancelled);
        assert!(std::fs::metadata(&cancellation_path).unwrap().len() <= 4096);
        std::fs::remove_file(cancellation_path).expect("remove cancellation destination");
    }

    #[test]
    fn stderr_can_have_a_smaller_limit_than_apk_stdout() {
        let result = run_child_with_limits(
            child_command("stderr"),
            Duration::from_secs(3),
            64 * 1024 * 1024,
            1024,
            Some(DeviceOperationKind::ReadApplicationAppOps),
            &CancellationToken::new(),
        );

        let error = result.expect_err("stderr is capped independently");
        assert_eq!(error.code, DeviceErrorCode::OutputLimitExceeded);
        assert_eq!(
            error.operation,
            Some(DeviceOperationKind::ReadApplicationAppOps)
        );
        assert_eq!(error.observed_bytes, Some(1025));
        assert_eq!(error.limit_bytes, Some(1024));
        assert_eq!(error.output_stream, Some(DeviceOutputStream::Stderr));
    }
}
