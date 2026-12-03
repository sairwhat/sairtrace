use std::{
    env, fs,
    path::{Path, PathBuf},
};

use sairtrace_core::device::{AdbToolSource, DeviceError, DeviceErrorCode};

#[derive(Clone, Debug)]
pub(crate) struct SdkRoot {
    pub path: PathBuf,
    pub source: AdbToolSource,
}

#[derive(Clone, Debug)]
pub(crate) struct AdbExecutable {
    pub path: PathBuf,
    pub source: AdbToolSource,
}

pub(crate) fn default_sdk_roots() -> Result<Vec<SdkRoot>, DeviceError> {
    let mut roots = Vec::new();
    append_env_root(
        &mut roots,
        "ANDROID_SDK_ROOT",
        AdbToolSource::AndroidSdkRoot,
    )?;
    append_env_root(&mut roots, "ANDROID_HOME", AdbToolSource::AndroidHome)?;

    if let Some(path) = standard_sdk_root() {
        roots.push(SdkRoot {
            path,
            source: AdbToolSource::StandardSdkLocation,
        });
    }

    Ok(roots)
}

fn append_env_root(
    roots: &mut Vec<SdkRoot>,
    variable: &str,
    source: AdbToolSource,
) -> Result<(), DeviceError> {
    let Some(value) = env::var_os(variable) else {
        return Ok(());
    };
    if value.is_empty() {
        return Ok(());
    }

    let path = PathBuf::from(value);
    if !path.is_absolute() {
        return Err(DeviceError::new(DeviceErrorCode::InvalidAdbExecutable));
    }

    roots.push(SdkRoot { path, source });
    Ok(())
}

fn standard_sdk_root() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        env::var_os("LOCALAPPDATA").map(|base| PathBuf::from(base).join("Android").join("Sdk"))
    }

    #[cfg(target_os = "macos")]
    {
        env::var_os("HOME").map(|home| PathBuf::from(home).join("Library/Android/sdk"))
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        env::var_os("HOME").map(|home| PathBuf::from(home).join("Android/Sdk"))
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", unix)))]
    {
        None
    }
}

pub(crate) fn locate_adb(roots: &[SdkRoot]) -> Result<AdbExecutable, DeviceError> {
    let executable_name = if cfg!(windows) { "adb.exe" } else { "adb" };

    for root in roots {
        if !root.path.is_absolute() {
            return Err(DeviceError::new(DeviceErrorCode::InvalidAdbExecutable));
        }

        let canonical_root = match root.path.canonicalize() {
            Ok(path) => path,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(DeviceError::new(DeviceErrorCode::InvalidAdbExecutable)),
        };
        if !canonical_root.is_dir() {
            return Err(DeviceError::new(DeviceErrorCode::InvalidAdbExecutable));
        }

        let platform_tools = canonical_root.join("platform-tools");
        let canonical_platform_tools = match platform_tools.canonicalize() {
            Ok(path) => path,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(DeviceError::new(DeviceErrorCode::InvalidAdbExecutable)),
        };
        if !same_path(&platform_tools, &canonical_platform_tools) {
            return Err(DeviceError::new(DeviceErrorCode::InvalidAdbExecutable));
        }

        let candidate = platform_tools.join(executable_name);
        let metadata = match fs::symlink_metadata(&candidate) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(DeviceError::new(DeviceErrorCode::InvalidAdbExecutable)),
        };
        if !metadata.file_type().is_file() || metadata.len() == 0 {
            return Err(DeviceError::new(DeviceErrorCode::InvalidAdbExecutable));
        }

        let canonical_candidate = candidate
            .canonicalize()
            .map_err(|_| DeviceError::new(DeviceErrorCode::InvalidAdbExecutable))?;
        let Some(parent) = canonical_candidate.parent() else {
            return Err(DeviceError::new(DeviceErrorCode::InvalidAdbExecutable));
        };
        let Some(file_name) = canonical_candidate.file_name() else {
            return Err(DeviceError::new(DeviceErrorCode::InvalidAdbExecutable));
        };
        if !same_path(parent, &canonical_platform_tools)
            || !file_name
                .to_string_lossy()
                .eq_ignore_ascii_case(executable_name)
        {
            return Err(DeviceError::new(DeviceErrorCode::InvalidAdbExecutable));
        }

        return Ok(AdbExecutable {
            path: canonical_candidate,
            source: root.source,
        });
    }

    Err(DeviceError::new(DeviceErrorCode::AdbNotFound))
}

fn same_path(left: &Path, right: &Path) -> bool {
    #[cfg(windows)]
    {
        left.to_string_lossy()
            .eq_ignore_ascii_case(&right.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        left == right
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };

    use super::{AdbExecutable, SdkRoot, locate_adb};
    use sairtrace_core::device::{AdbToolSource, DeviceErrorCode};

    fn temporary_sdk_root() -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after UNIX epoch")
            .as_nanos();
        let root = std::env::temp_dir().join(format!("sairtrace-adb-test-{unique}"));
        fs::create_dir_all(root.join("platform-tools")).expect("create SDK fixture");
        fs::write(
            root.join("platform-tools")
                .join(if cfg!(windows) { "adb.exe" } else { "adb" }),
            b"synthetic executable placeholder",
        )
        .expect("write synthetic ADB placeholder");
        root
    }

    #[test]
    fn discovers_only_adb_under_an_absolute_sdk_root() {
        let root = temporary_sdk_root();
        let result = locate_adb(&[SdkRoot {
            path: root.clone(),
            source: AdbToolSource::AndroidSdkRoot,
        }]);

        assert!(matches!(
            result,
            Ok(AdbExecutable {
                source: AdbToolSource::AndroidSdkRoot,
                ..
            })
        ));
        fs::remove_dir_all(root).expect("remove SDK fixture");
    }

    #[test]
    fn rejects_relative_roots_instead_of_searching_the_current_directory() {
        let error = locate_adb(&[SdkRoot {
            path: PathBuf::from("."),
            source: AdbToolSource::AndroidSdkRoot,
        }])
        .expect_err("relative root must be rejected");

        assert_eq!(error.code, DeviceErrorCode::InvalidAdbExecutable);
    }

    #[test]
    fn missing_executable_is_not_reported_as_an_empty_device_list() {
        let root =
            std::env::temp_dir().join(format!("sairtrace-adb-missing-{}", std::process::id()));
        let error = locate_adb(&[SdkRoot {
            path: root,
            source: AdbToolSource::StandardSdkLocation,
        }])
        .expect_err("missing tool should be an explicit error");

        assert_eq!(error.code, DeviceErrorCode::AdbNotFound);
    }
}
