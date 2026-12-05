//! Bounded, local APK metadata extraction. This crate has no Tauri or ADB
//! dependency; callers provide one APK artifact at a time.

#![forbid(unsafe_code)]

use std::{
    collections::{HashMap, HashSet},
    env,
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, Cursor, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use apk_info_zip::{Signature, ZipEntry as SignatureArchive};
use base64::Engine;
use image::{DynamicImage, GenericImageView, ImageFormat, ImageReader, Limits, Rgba, RgbaImage};
use sairtrace_core::{
    application::{
        ApplicationIconMetadata, ApplicationIconState, ApplicationLabelState,
        ApplicationManifestMetadata, ApplicationMetadataWarning, ApplicationMetadataWarningCode,
        LocalizedApplicationLabel, Observation, SigningCertificateMetadata,
    },
    device::{CancellationToken, DeviceError, DeviceErrorCode},
};
use zip::ZipArchive;

// Keep APK memory bounded while supporting the 230.6 MB Chrome base APK
// measured on the Galaxy A71 Android 13 verification device.
const MAX_APK_BYTES: usize = 256 * 1024 * 1024;
const MAX_ZIP_ENTRIES: usize = 10_000;
const MAX_RESOURCE_TABLE_ENTRIES: usize = 20_000;
const MAX_CENTRAL_DIRECTORY_BYTES: usize = 4 * 1024 * 1024;
const MAX_APK_SIGNING_BLOCK_BYTES: usize = 4 * 1024 * 1024;
const MAX_V1_SIGNATURE_ENTRY_BYTES: usize = 1024 * 1024;
const MAX_V1_SIGNATURE_TOTAL_BYTES: usize = 4 * 1024 * 1024;
const MAX_ICON_ENTRY_BYTES: usize = 1024 * 1024;
const MAX_ICON_DIMENSION: u32 = 512;
const THUMBNAIL_DIMENSION: u32 = 128;
const MAX_ICON_PIXELS: u64 = MAX_ICON_DIMENSION as u64 * MAX_ICON_DIMENSION as u64;
const MAX_BADGING_OUTPUT: usize = 2 * 1024 * 1024;
const MAX_RESOURCE_OUTPUT: usize = 8 * 1024 * 1024;
const MAX_ICON_OUTPUT_BYTES: usize = 256 * 1024;
const MAX_LABEL_BYTES: usize = 4096;
const MAX_LABELS: usize = 64;
const MAX_CERTIFICATES: usize = 16;
const AAPT_TIMEOUT: Duration = Duration::from_secs(20);
const CHILD_POLL_INTERVAL: Duration = Duration::from_millis(10);
static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApkAnalysis {
    pub labels: Vec<LocalizedApplicationLabel>,
    pub icon: ApplicationIconMetadata,
    pub manifest: ApplicationManifestMetadata,
    pub signing_certificates: Observation<Vec<SigningCertificateMetadata>>,
    pub warnings: Vec<ApplicationMetadataWarning>,
}

/// A private, short-lived local file used to stream one selected APK from ADB
/// and analyze it without keeping the full artifact in a Rust byte buffer.
pub struct StagedApk {
    directory: PathBuf,
    path: PathBuf,
}

impl StagedApk {
    pub fn create() -> Result<Self, DeviceError> {
        create_staged_apk()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StagedApk {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        let _ = fs::remove_dir(&self.directory);
    }
}

#[derive(Default)]
pub struct ApkAnalyzer {
    aapt2: Mutex<Option<PathBuf>>,
}

impl ApkAnalyzer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn analyze_apk(
        &self,
        apk: &[u8],
        expected_package_id: &str,
        cancellation: &CancellationToken,
    ) -> Result<ApkAnalysis, DeviceError> {
        let staged_apk = StagedApk::create()?;
        fs::write(staged_apk.path(), apk)
            .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?;
        self.analyze_apk_file(staged_apk.path(), expected_package_id, cancellation)
    }

    pub fn analyze_apk_file(
        &self,
        apk_path: &Path,
        expected_package_id: &str,
        cancellation: &CancellationToken,
    ) -> Result<ApkAnalysis, DeviceError> {
        if cancellation.is_cancelled() {
            return Err(DeviceError::new(if cancellation.is_timed_out() {
                DeviceErrorCode::TimedOut
            } else {
                DeviceErrorCode::Cancelled
            }));
        }
        let metadata = fs::symlink_metadata(apk_path)
            .map_err(|_| DeviceError::new(DeviceErrorCode::ApkNotAccessible))?;
        if !metadata.file_type().is_file() {
            return Err(DeviceError::new(DeviceErrorCode::ApkMalformed));
        }
        if metadata.len() > MAX_APK_BYTES as u64 {
            return Err(DeviceError::new(DeviceErrorCode::ApkLimitExceeded));
        }
        let apk_path = apk_path
            .canonicalize()
            .map_err(|_| DeviceError::new(DeviceErrorCode::ApkNotAccessible))?;
        validate_zip_index_file(&apk_path)?;
        let aapt2 = self.locate_aapt2()?;
        let badging = run_aapt2(
            &aapt2,
            &["dump", "badging"],
            &apk_path,
            &[],
            MAX_BADGING_OUTPUT,
            AAPT_TIMEOUT,
            cancellation,
        )?;
        let parsed = parse_badging(&badging)?;
        if parsed.package_id.as_deref() != Some(expected_package_id) {
            return Err(DeviceError::new(DeviceErrorCode::ApkMalformed));
        }

        let mut warnings = Vec::new();
        let icon = match parsed.icon_path.as_deref() {
            Some(icon_path) => match self.read_icon(&apk_path, icon_path, cancellation) {
                Ok(icon) => icon,
                Err(IconReadError::Warning {
                    code,
                    observed,
                    limit,
                }) => {
                    warnings.push(ApplicationMetadataWarning {
                        code,
                        observed: observed.map(|value| value as u64),
                        limit: limit.map(|value| value as u64),
                    });
                    unavailable_icon()
                }
                Err(IconReadError::Device(error)) => return Err(error),
            },
            None => ApplicationIconMetadata {
                state: ApplicationIconState::Missing,
                adaptive: false,
                data_url: None,
            },
        };
        let signing_certificates = read_signing_certificates_file(&apk_path);

        Ok(ApkAnalysis {
            labels: parsed.labels,
            icon,
            manifest: ApplicationManifestMetadata {
                package_id: Observation::Available(expected_package_id.to_owned()),
                version_name: parsed.version_name,
                version_code: parsed.version_code,
                minimum_sdk: parsed.minimum_sdk,
                target_sdk: parsed.target_sdk,
                split_names: parsed.split_name.into_iter().collect(),
            },
            signing_certificates,
            warnings,
        })
    }

    fn locate_aapt2(&self) -> Result<PathBuf, DeviceError> {
        let mut cached = self
            .aapt2
            .lock()
            .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?;
        if let Some(path) = cached.as_ref()
            && path.is_file()
        {
            return Ok(path.clone());
        }
        let path = locate_aapt2(&sdk_roots())?;
        *cached = Some(path.clone());
        Ok(path)
    }

    fn read_icon(
        &self,
        apk_path: &Path,
        entry_path: &str,
        cancellation: &CancellationToken,
    ) -> Result<ApplicationIconMetadata, IconReadError> {
        if !valid_resource_path(entry_path) {
            return Ok(unknown_icon());
        }
        let entry = read_zip_entry_file(apk_path, entry_path).map_err(IconReadError::from)?;
        if entry_path.ends_with(".xml") {
            let xml_tree = run_aapt2(
                &self.locate_aapt2()?,
                &["dump", "xmltree", "--file", entry_path],
                apk_path,
                &[],
                MAX_BADGING_OUTPUT,
                AAPT_TIMEOUT,
                cancellation,
            )
            .map_err(IconReadError::from)?;
            let tree_text = std::str::from_utf8(&xml_tree).map_err(|_| {
                IconReadError::Device(DeviceError::new(DeviceErrorCode::ApkMalformed))
            })?;
            return self.read_xml_icon(apk_path, tree_text, cancellation);
        }
        raster_icon(&entry, false).map_err(IconReadError::from)
    }

    fn read_xml_icon(
        &self,
        apk_path: &Path,
        tree_text: &str,
        cancellation: &CancellationToken,
    ) -> Result<ApplicationIconMetadata, IconReadError> {
        let adaptive_layers = parse_adaptive_layers(tree_text);
        let resource_keys = if let Some((background, foreground)) = &adaptive_layers {
            vec![background.clone(), foreground.clone()]
        } else {
            vector_resource_references(tree_text)
        };
        if resource_keys.iter().any(|key| is_framework_resource(key)) {
            return Err(IconReadError::Warning {
                code: ApplicationMetadataWarningCode::IconFrameworkResourceUnavailable,
                observed: None,
                limit: None,
            });
        }
        let resource_dump = run_aapt2(
            &self.locate_aapt2()?,
            &["dump", "resources"],
            apk_path,
            &[],
            MAX_RESOURCE_OUTPUT,
            AAPT_TIMEOUT,
            cancellation,
        )
        .map_err(|error| {
            if error.code == DeviceErrorCode::ApkLimitExceeded {
                IconReadError::Warning {
                    code: ApplicationMetadataWarningCode::IconResourceOutputLimit,
                    observed: Some(MAX_RESOURCE_OUTPUT.saturating_add(1)),
                    limit: Some(MAX_RESOURCE_OUTPUT),
                }
            } else {
                IconReadError::Device(error)
            }
        })?;
        let resource_text = std::str::from_utf8(&resource_dump)
            .map_err(|_| IconReadError::Device(DeviceError::new(DeviceErrorCode::ApkMalformed)))?;
        let resources =
            parse_requested_resource_values(resource_text, &resource_keys).map_err(|limit| {
                IconReadError::Warning {
                    code: ApplicationMetadataWarningCode::IconResourceScanLimit,
                    observed: Some(limit.observed),
                    limit: Some(limit.limit),
                }
            })?;
        let Some((background, foreground)) = adaptive_layers else {
            if tree_text
                .lines()
                .any(|line| line.trim_start().starts_with("E: vector"))
            {
                let Some(vector) = render_vector(tree_text, &resources) else {
                    return Ok(ApplicationIconMetadata {
                        state: ApplicationIconState::Unsupported,
                        adaptive: false,
                        data_url: None,
                    });
                };
                return icon_from_image(DynamicImage::ImageRgba8(vector), false)
                    .map_err(IconReadError::from);
            }
            return Ok(ApplicationIconMetadata {
                state: ApplicationIconState::Unsupported,
                adaptive: tree_text
                    .lines()
                    .any(|line| line.trim_start().starts_with("E: adaptive-icon")),
                data_url: None,
            });
        };
        let background = resolve_resource_value(&background, &resources);
        let foreground = resolve_resource_value(&foreground, &resources);
        let Some(background) =
            self.load_adaptive_layer(apk_path, &background, &resources, cancellation)?
        else {
            return Ok(ApplicationIconMetadata {
                state: ApplicationIconState::Unsupported,
                adaptive: true,
                data_url: None,
            });
        };
        let Some(foreground) =
            self.load_adaptive_layer(apk_path, &foreground, &resources, cancellation)?
        else {
            return Ok(ApplicationIconMetadata {
                state: ApplicationIconState::Unsupported,
                adaptive: true,
                data_url: None,
            });
        };
        let mut canvas = adaptive_layer_canvas(&background);
        let foreground = adaptive_layer_canvas(&foreground);
        image::imageops::overlay(&mut canvas, &foreground, 0, 0);
        icon_from_image(DynamicImage::ImageRgba8(canvas), true).map_err(IconReadError::from)
    }

    fn load_adaptive_layer(
        &self,
        apk_path: &Path,
        value: &str,
        resources: &HashMap<String, String>,
        cancellation: &CancellationToken,
    ) -> Result<Option<RgbaImage>, IconReadError> {
        let value = resolve_resource_value(value, resources);
        if let Some(color) = parse_color(&value) {
            return Ok(Some(RgbaImage::from_pixel(
                MAX_ICON_DIMENSION,
                MAX_ICON_DIMENSION,
                color,
            )));
        }
        if !valid_resource_path(&value) {
            return Ok(None);
        }
        let bytes = read_zip_entry_file(apk_path, &value).map_err(IconReadError::from)?;
        if value.ends_with(".xml") {
            let xml_tree = run_aapt2(
                &self.locate_aapt2()?,
                &["dump", "xmltree", "--file", &value],
                apk_path,
                &[],
                MAX_BADGING_OUTPUT,
                AAPT_TIMEOUT,
                cancellation,
            )
            .map_err(IconReadError::from)?;
            let xml_tree = std::str::from_utf8(&xml_tree).map_err(|_| {
                IconReadError::Device(DeviceError::new(DeviceErrorCode::ApkMalformed))
            })?;
            return Ok(render_vector(xml_tree, resources));
        }
        decode_raster(&bytes).map_err(IconReadError::from)
    }
}

fn unknown_icon() -> ApplicationIconMetadata {
    ApplicationIconMetadata {
        state: ApplicationIconState::Unknown,
        adaptive: false,
        data_url: None,
    }
}

fn unavailable_icon() -> ApplicationIconMetadata {
    ApplicationIconMetadata {
        state: ApplicationIconState::Unavailable,
        adaptive: false,
        data_url: None,
    }
}

enum IconReadError {
    Device(DeviceError),
    Warning {
        code: ApplicationMetadataWarningCode,
        observed: Option<usize>,
        limit: Option<usize>,
    },
}

impl From<DeviceError> for IconReadError {
    fn from(error: DeviceError) -> Self {
        match error.code {
            DeviceErrorCode::ApkLimitExceeded => Self::Warning {
                code: ApplicationMetadataWarningCode::IconAssetLimit,
                observed: error.observed_bytes,
                limit: error.limit_bytes,
            },
            DeviceErrorCode::ApkNotAccessible => Self::Warning {
                code: ApplicationMetadataWarningCode::IconAssetUnavailable,
                observed: None,
                limit: None,
            },
            DeviceErrorCode::ApkMalformed
            | DeviceErrorCode::BuildToolFailed
            | DeviceErrorCode::ApkToolsNotFound => Self::Warning {
                code: ApplicationMetadataWarningCode::IconResourceFormatUnsupported,
                observed: None,
                limit: None,
            },
            _ => Self::Device(error),
        }
    }
}

#[derive(Default)]
struct SdkRoots(Vec<PathBuf>);

fn sdk_roots() -> SdkRoots {
    let mut roots = Vec::new();
    for name in ["ANDROID_SDK_ROOT", "ANDROID_HOME"] {
        if let Some(root) = env::var_os(name).map(PathBuf::from)
            && root.is_absolute()
        {
            roots.push(root);
        }
    }
    if let Some(root) = standard_sdk_root() {
        roots.push(root);
    }
    roots.sort();
    roots.dedup();
    SdkRoots(roots)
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

fn locate_aapt2(roots: &SdkRoots) -> Result<PathBuf, DeviceError> {
    let executable_name = if cfg!(windows) { "aapt2.exe" } else { "aapt2" };
    for root in &roots.0 {
        if !root.is_absolute() {
            continue;
        }
        let Ok(canonical_root) = root.canonicalize() else {
            continue;
        };
        if !canonical_root.is_dir() {
            continue;
        }
        let build_tools = canonical_root.join("build-tools");
        let Ok(canonical_build_tools) = build_tools.canonicalize() else {
            continue;
        };
        if canonical_build_tools.parent() != Some(canonical_root.as_path()) {
            continue;
        }
        let Ok(entries) = fs::read_dir(&canonical_build_tools) else {
            continue;
        };
        let mut versions = entries
            .filter_map(Result::ok)
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
            .filter_map(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                parse_version(&name).map(|version| (version, entry.path()))
            })
            .collect::<Vec<_>>();
        versions.sort_by(|left, right| right.0.cmp(&left.0));
        for (_, version_dir) in versions {
            let candidate = version_dir.join(executable_name);
            let Ok(metadata) = fs::symlink_metadata(&candidate) else {
                continue;
            };
            if !metadata.file_type().is_file() || metadata.len() == 0 {
                continue;
            }
            let Ok(canonical_candidate) = candidate.canonicalize() else {
                continue;
            };
            if canonical_candidate.parent() != version_dir.canonicalize().ok().as_deref() {
                continue;
            }
            return Ok(canonical_candidate);
        }
    }
    Err(DeviceError::new(DeviceErrorCode::ApkToolsNotFound))
}

fn parse_version(value: &str) -> Option<Vec<u32>> {
    if value.is_empty()
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        return None;
    }
    let parts = value
        .split('.')
        .map(str::parse::<u32>)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    (!parts.is_empty()).then_some(parts)
}

fn create_staged_apk() -> Result<StagedApk, DeviceError> {
    let root = env::temp_dir();
    for _ in 0..8 {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let directory = root.join(format!(
            "sairtrace-apk-{}-{nanos:x}-{id:x}",
            std::process::id()
        ));
        match fs::create_dir(&directory) {
            Ok(()) => {
                #[cfg(unix)]
                if fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).is_err() {
                    let _ = fs::remove_dir(&directory);
                    return Err(DeviceError::new(DeviceErrorCode::Internal));
                }
                let path = directory.join("artifact.apk");
                if OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .open(&path)
                    .is_err()
                {
                    let _ = fs::remove_file(&path);
                    let _ = fs::remove_dir(&directory);
                    return Err(DeviceError::new(DeviceErrorCode::Internal));
                }
                return Ok(StagedApk { directory, path });
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(DeviceError::new(DeviceErrorCode::Internal)),
        }
    }
    Err(DeviceError::new(DeviceErrorCode::Internal))
}

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[derive(Debug)]
struct ParsedBadging {
    package_id: Option<String>,
    split_name: Option<String>,
    version_name: Observation<String>,
    version_code: Observation<u64>,
    minimum_sdk: Observation<u32>,
    target_sdk: Observation<u32>,
    labels: Vec<LocalizedApplicationLabel>,
    icon_path: Option<String>,
}

fn parse_badging(bytes: &[u8]) -> Result<ParsedBadging, DeviceError> {
    let output =
        std::str::from_utf8(bytes).map_err(|_| DeviceError::new(DeviceErrorCode::ApkMalformed))?;
    let mut package_id = None;
    let mut split_name = None;
    let mut version_name = Observation::Unknown;
    let mut version_code = Observation::Unknown;
    let mut minimum_sdk = Observation::Unavailable;
    let mut target_sdk = Observation::Unavailable;
    let mut labels = HashMap::<String, LocalizedApplicationLabel>::new();
    let mut icons = Vec::<(u16, String)>::new();

    for line in output.lines() {
        if let Some(rest) = line.strip_prefix("package:") {
            if package_id.is_some() {
                return Err(DeviceError::new(DeviceErrorCode::ApkMalformed));
            }
            let fields = parse_quoted_fields(rest);
            let name = fields.get("name").cloned();
            if name.as_deref().is_none_or(|name| !valid_package_id(name)) {
                return Err(DeviceError::new(DeviceErrorCode::ApkMalformed));
            }
            package_id = name;
            split_name = fields
                .get("split")
                .or_else(|| fields.get("splitName"))
                .cloned();
            if split_name
                .as_deref()
                .is_some_and(|value| !valid_split_name(value))
            {
                return Err(DeviceError::new(DeviceErrorCode::ApkMalformed));
            }
            version_name = fields
                .get("versionName")
                .map_or(Observation::Unavailable, |value| {
                    Observation::Available(limit_text(value, MAX_LABEL_BYTES))
                });
            version_code = fields
                .get("versionCode")
                .and_then(|value| value.parse::<u64>().ok())
                .map_or(Observation::Unknown, Observation::Available);
        } else if let Some(value) = parse_single_quoted_line(line, "sdkVersion:") {
            minimum_sdk = value
                .parse::<u32>()
                .map_or(Observation::Unknown, Observation::Available);
        } else if let Some(value) = parse_single_quoted_line(line, "targetSdkVersion:") {
            target_sdk = value
                .parse::<u32>()
                .map_or(Observation::Unknown, Observation::Available);
        } else if line.starts_with("application-label") {
            let (locale, value) = parse_label_line(line)
                .ok_or_else(|| DeviceError::new(DeviceErrorCode::ApkMalformed))?;
            if !valid_locale_code(&locale) {
                return Err(DeviceError::new(DeviceErrorCode::ApkMalformed));
            }
            if labels.len() < MAX_LABELS {
                let value = limit_text(&value, MAX_LABEL_BYTES);
                let state = if value.is_empty() {
                    ApplicationLabelState::Blank
                } else if value.chars().all(char::is_whitespace) {
                    ApplicationLabelState::WhitespaceOnly
                } else {
                    ApplicationLabelState::Available
                };
                labels
                    .entry(locale.clone())
                    .or_insert(LocalizedApplicationLabel {
                        locale,
                        state,
                        value: Some(value),
                    });
            }
        } else if line.starts_with("application-icon") {
            let (density, value) = parse_icon_line(line)
                .ok_or_else(|| DeviceError::new(DeviceErrorCode::ApkMalformed))?;
            if !valid_resource_path(&value) {
                return Err(DeviceError::new(DeviceErrorCode::ApkMalformed));
            }
            if icons.len() < 32 {
                icons.push((density, value));
            }
        }
    }

    let package_id = package_id.ok_or_else(|| DeviceError::new(DeviceErrorCode::ApkMalformed))?;
    let mut labels = labels.into_values().collect::<Vec<_>>();
    labels.sort_by(|left, right| left.locale.cmp(&right.locale));
    let icon_path = icons
        .into_iter()
        .max_by_key(|(density, _)| *density)
        .map(|(_, path)| path);
    Ok(ParsedBadging {
        package_id: Some(package_id),
        split_name,
        version_name,
        version_code,
        minimum_sdk,
        target_sdk,
        labels,
        icon_path,
    })
}

fn parse_quoted_fields(input: &str) -> HashMap<String, String> {
    let mut fields = HashMap::new();
    let mut chars = input.chars().peekable();
    loop {
        while chars
            .peek()
            .is_some_and(|character| character.is_whitespace())
        {
            chars.next();
        }
        if chars.peek().is_none() {
            break;
        }
        let mut key = String::new();
        while let Some(character) = chars.peek().copied() {
            if character == '=' || character.is_whitespace() {
                break;
            }
            key.push(character);
            chars.next();
        }
        if chars.next() != Some('=') {
            while chars
                .peek()
                .is_some_and(|character| !character.is_whitespace())
            {
                chars.next();
            }
            continue;
        }
        let value = if chars.peek() == Some(&'\'') {
            chars.next();
            read_quoted(&mut chars).unwrap_or_default()
        } else {
            let mut value = String::new();
            while let Some(character) = chars.peek().copied() {
                if character.is_whitespace() {
                    break;
                }
                value.push(character);
                chars.next();
            }
            value
        };
        if !key.is_empty() {
            fields.insert(key, value);
        }
    }
    fields
}

fn parse_single_quoted_line(line: &str, prefix: &str) -> Option<String> {
    let value = line.strip_prefix(prefix)?.trim_start();
    let mut chars = value.chars().peekable();
    if chars.next()? != '\'' {
        return None;
    }
    read_quoted(&mut chars)
}

fn read_quoted(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Option<String> {
    let mut value = String::new();
    let mut escaped = false;
    for character in chars.by_ref() {
        if escaped {
            value.push(character);
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == '\'' {
            return Some(value);
        } else {
            value.push(character);
        }
        if value.len() > MAX_LABEL_BYTES * 2 {
            return Some(limit_text(&value, MAX_LABEL_BYTES));
        }
    }
    None
}

fn parse_label_line(line: &str) -> Option<(String, String)> {
    let (key, _) = line.split_once(':')?;
    let locale = if key == "application-label" {
        String::new()
    } else {
        key.strip_prefix("application-label-")?.to_owned()
    };
    Some((locale, parse_single_quoted_line(line, &format!("{key}:"))?))
}

fn parse_icon_line(line: &str) -> Option<(u16, String)> {
    let (key, _) = line.split_once(':')?;
    let density = if key == "application-icon" {
        0
    } else {
        match key.strip_prefix("application-icon-")? {
            "ldpi" => 120,
            "mdpi" => 160,
            "tvdpi" => 213,
            "hdpi" => 240,
            "xhdpi" => 320,
            "xxhdpi" => 480,
            "xxxhdpi" => 640,
            value => value.parse::<u16>().ok()?,
        }
    };
    Some((density, parse_single_quoted_line(line, &format!("{key}:"))?))
}

fn valid_package_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && value.split('.').all(|part| {
            !part.is_empty()
                && part.as_bytes()[0].is_ascii_alphanumeric()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })
}

fn valid_split_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn valid_locale_code(value: &str) -> bool {
    value.len() <= 40
        && (value.is_empty()
            || (value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
                && !value.starts_with('-')
                && !value.starts_with('_')
                && !value.ends_with('-')
                && !value.ends_with('_')))
}

fn valid_resource_path(value: &str) -> bool {
    if !value.starts_with("res/") || value.len() > 512 || value.contains('\\') {
        return false;
    }
    value.split('/').all(|part| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_-.".contains(&byte))
    })
}

fn limit_text(value: &str, max_bytes: usize) -> String {
    let mut output = String::new();
    for character in value.chars() {
        if character.is_control() && !character.is_whitespace() {
            continue;
        }
        if output.len().saturating_add(character.len_utf8()) > max_bytes {
            break;
        }
        output.push(character);
    }
    output
}

#[cfg(test)]
fn validate_zip_index(bytes: &[u8]) -> Result<(), DeviceError> {
    if bytes.len() < 22 {
        return Err(DeviceError::new(DeviceErrorCode::ApkMalformed));
    }
    if bytes.len() > MAX_APK_BYTES {
        return Err(DeviceError::new(DeviceErrorCode::ApkLimitExceeded));
    }
    let tail_start = bytes.len().saturating_sub(22 + u16::MAX as usize);
    let end_record = bytes[tail_start..]
        .windows(4)
        .rposition(|window| window == b"PK\x05\x06")
        .map(|index| tail_start + index)
        .ok_or_else(|| DeviceError::new(DeviceErrorCode::ApkMalformed))?;
    if end_record + 22 > bytes.len() {
        return Err(DeviceError::new(DeviceErrorCode::ApkMalformed));
    }
    let comment_length = read_u16(bytes, end_record + 20)? as usize;
    if end_record + 22 + comment_length != bytes.len() {
        return Err(DeviceError::new(DeviceErrorCode::ApkMalformed));
    }
    let disk_number = read_u16(bytes, end_record + 4)?;
    let central_directory_disk = read_u16(bytes, end_record + 6)?;
    let disk_entries = read_u16(bytes, end_record + 8)?;
    let total_entries = read_u16(bytes, end_record + 10)?;
    let directory_size = read_u32(bytes, end_record + 12)? as usize;
    let directory_offset = read_u32(bytes, end_record + 16)? as usize;
    if disk_number != 0
        || central_directory_disk != 0
        || disk_entries != total_entries
        || total_entries == u16::MAX
        || directory_size == u32::MAX as usize
        || directory_offset == u32::MAX as usize
    {
        return Err(DeviceError::new(DeviceErrorCode::ApkMalformed));
    }
    if total_entries as usize > MAX_ZIP_ENTRIES
        || directory_size > MAX_CENTRAL_DIRECTORY_BYTES
        || directory_offset
            .checked_add(directory_size)
            .is_none_or(|end| end > end_record)
    {
        return Err(DeviceError::new(DeviceErrorCode::ApkLimitExceeded));
    }
    if directory_offset >= 24 && directory_offset <= bytes.len() {
        let magic_start = directory_offset.saturating_sub(16);
        if bytes.get(magic_start..directory_offset) == Some(b"APK Sig Block 42") {
            let size_start = directory_offset - 24;
            let block_size = usize::try_from(read_u64(bytes, size_start)?)
                .map_err(|_| DeviceError::new(DeviceErrorCode::ApkLimitExceeded))?;
            let total_size = block_size
                .checked_add(8)
                .ok_or_else(|| DeviceError::new(DeviceErrorCode::ApkLimitExceeded))?;
            if total_size > MAX_APK_SIGNING_BLOCK_BYTES || total_size > directory_offset {
                return Err(DeviceError::new(DeviceErrorCode::ApkLimitExceeded));
            }
        }
    }
    Ok(())
}

fn validate_zip_index_file(path: &Path) -> Result<(), DeviceError> {
    let mut file =
        File::open(path).map_err(|_| DeviceError::new(DeviceErrorCode::ApkNotAccessible))?;
    let file_len = usize::try_from(
        file.metadata()
            .map_err(|_| DeviceError::new(DeviceErrorCode::ApkNotAccessible))?
            .len(),
    )
    .map_err(|_| DeviceError::new(DeviceErrorCode::ApkLimitExceeded))?;
    if file_len < 22 {
        return Err(DeviceError::new(DeviceErrorCode::ApkMalformed));
    }
    if file_len > MAX_APK_BYTES {
        return Err(DeviceError::new(DeviceErrorCode::ApkLimitExceeded));
    }
    let tail_start = file_len.saturating_sub(22 + u16::MAX as usize);
    let mut tail = vec![0; file_len - tail_start];
    file.seek(SeekFrom::Start(tail_start as u64))
        .and_then(|_| file.read_exact(&mut tail))
        .map_err(|_| DeviceError::new(DeviceErrorCode::ApkMalformed))?;
    let end_record = tail
        .windows(4)
        .rposition(|window| window == b"PK\x05\x06")
        .ok_or_else(|| DeviceError::new(DeviceErrorCode::ApkMalformed))?;
    if end_record + 22 > tail.len() {
        return Err(DeviceError::new(DeviceErrorCode::ApkMalformed));
    }
    let comment_length = read_u16(&tail, end_record + 20)? as usize;
    if end_record + 22 + comment_length != tail.len() {
        return Err(DeviceError::new(DeviceErrorCode::ApkMalformed));
    }
    let disk_number = read_u16(&tail, end_record + 4)?;
    let central_directory_disk = read_u16(&tail, end_record + 6)?;
    let disk_entries = read_u16(&tail, end_record + 8)?;
    let total_entries = read_u16(&tail, end_record + 10)?;
    let directory_size = read_u32(&tail, end_record + 12)? as usize;
    let directory_offset = read_u32(&tail, end_record + 16)? as usize;
    let end_record_offset = tail_start
        .checked_add(end_record)
        .ok_or_else(|| DeviceError::new(DeviceErrorCode::ApkMalformed))?;
    if disk_number != 0
        || central_directory_disk != 0
        || disk_entries != total_entries
        || total_entries == u16::MAX
        || directory_size == u32::MAX as usize
        || directory_offset == u32::MAX as usize
    {
        return Err(DeviceError::new(DeviceErrorCode::ApkMalformed));
    }
    if total_entries as usize > MAX_ZIP_ENTRIES
        || directory_size > MAX_CENTRAL_DIRECTORY_BYTES
        || directory_offset
            .checked_add(directory_size)
            .is_none_or(|end| end > end_record_offset)
    {
        return Err(DeviceError::new(DeviceErrorCode::ApkLimitExceeded));
    }
    if directory_offset >= 24 {
        let mut signing_block_tail = [0u8; 24];
        file.seek(SeekFrom::Start((directory_offset - 24) as u64))
            .and_then(|_| file.read_exact(&mut signing_block_tail))
            .map_err(|_| DeviceError::new(DeviceErrorCode::ApkMalformed))?;
        if &signing_block_tail[8..] == b"APK Sig Block 42" {
            let block_size = usize::try_from(u64::from_le_bytes(
                signing_block_tail[..8]
                    .try_into()
                    .map_err(|_| DeviceError::new(DeviceErrorCode::ApkMalformed))?,
            ))
            .map_err(|_| DeviceError::new(DeviceErrorCode::ApkLimitExceeded))?;
            let total_size = block_size
                .checked_add(8)
                .ok_or_else(|| DeviceError::new(DeviceErrorCode::ApkLimitExceeded))?;
            if total_size > MAX_APK_SIGNING_BLOCK_BYTES || total_size > directory_offset {
                return Err(DeviceError::new(DeviceErrorCode::ApkLimitExceeded));
            }
        }
    }
    Ok(())
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, DeviceError> {
    let value = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| DeviceError::new(DeviceErrorCode::ApkMalformed))?;
    Ok(u16::from_le_bytes([value[0], value[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, DeviceError> {
    let value = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| DeviceError::new(DeviceErrorCode::ApkMalformed))?;
    Ok(u32::from_le_bytes([value[0], value[1], value[2], value[3]]))
}

#[cfg(test)]
fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, DeviceError> {
    let value = bytes
        .get(offset..offset + 8)
        .ok_or_else(|| DeviceError::new(DeviceErrorCode::ApkMalformed))?;
    Ok(u64::from_le_bytes([
        value[0], value[1], value[2], value[3], value[4], value[5], value[6], value[7],
    ]))
}

#[cfg(test)]
fn read_zip_entry(apk: &[u8], entry_path: &str) -> Result<Vec<u8>, DeviceError> {
    validate_zip_index(apk)?;
    let mut archive = ZipArchive::new(Cursor::new(apk))
        .map_err(|_| DeviceError::new(DeviceErrorCode::ApkMalformed))?;
    if archive.len() > MAX_ZIP_ENTRIES {
        return Err(DeviceError::new(DeviceErrorCode::ApkLimitExceeded));
    }
    let entry = archive
        .by_name(entry_path)
        .map_err(|_| DeviceError::new(DeviceErrorCode::ApkMalformed))?;
    if entry.is_symlink() || !entry.is_file() || entry.size() > MAX_ICON_ENTRY_BYTES as u64 {
        return Err(DeviceError::new(DeviceErrorCode::ApkLimitExceeded));
    }
    let mut limited = entry.take(MAX_ICON_ENTRY_BYTES as u64 + 1);
    let mut bytes = Vec::with_capacity((MAX_ICON_ENTRY_BYTES / 4).min(64 * 1024));
    limited
        .read_to_end(&mut bytes)
        .map_err(|_| DeviceError::new(DeviceErrorCode::ApkMalformed))?;
    if bytes.len() > MAX_ICON_ENTRY_BYTES {
        return Err(DeviceError::new(DeviceErrorCode::ApkLimitExceeded));
    }
    Ok(bytes)
}

fn read_zip_entry_file(path: &Path, entry_path: &str) -> Result<Vec<u8>, DeviceError> {
    validate_zip_index_file(path)?;
    let file = File::open(path).map_err(|_| DeviceError::new(DeviceErrorCode::ApkNotAccessible))?;
    let mut archive =
        ZipArchive::new(file).map_err(|_| DeviceError::new(DeviceErrorCode::ApkMalformed))?;
    if archive.len() > MAX_ZIP_ENTRIES {
        return Err(DeviceError::new(DeviceErrorCode::ApkLimitExceeded));
    }
    if !archive
        .file_names()
        .any(|name| name.is_ok_and(|name| name.as_ref() == entry_path))
    {
        return Err(DeviceError::new(DeviceErrorCode::ApkNotAccessible));
    }
    let entry = archive
        .by_name(entry_path)
        .map_err(|_| DeviceError::new(DeviceErrorCode::ApkMalformed))?;
    if entry.is_symlink() || !entry.is_file() || entry.size() > MAX_ICON_ENTRY_BYTES as u64 {
        return Err(DeviceError::new(DeviceErrorCode::ApkLimitExceeded));
    }
    let mut limited = entry.take(MAX_ICON_ENTRY_BYTES as u64 + 1);
    let mut bytes = Vec::with_capacity((MAX_ICON_ENTRY_BYTES / 4).min(64 * 1024));
    limited
        .read_to_end(&mut bytes)
        .map_err(|_| DeviceError::new(DeviceErrorCode::ApkMalformed))?;
    if bytes.len() > MAX_ICON_ENTRY_BYTES {
        return Err(DeviceError::new(DeviceErrorCode::ApkLimitExceeded));
    }
    Ok(bytes)
}

fn raster_icon(bytes: &[u8], adaptive: bool) -> Result<ApplicationIconMetadata, DeviceError> {
    match decode_raster(bytes) {
        Ok(Some(image)) => icon_from_image(DynamicImage::ImageRgba8(image), adaptive),
        Ok(None) => Ok(ApplicationIconMetadata {
            state: ApplicationIconState::Unsupported,
            adaptive,
            data_url: None,
        }),
        Err(error) if error.code == DeviceErrorCode::ApkLimitExceeded => Err(error),
        Err(_) => Ok(unknown_icon()),
    }
}

fn decode_raster(bytes: &[u8]) -> Result<Option<RgbaImage>, DeviceError> {
    if bytes.is_empty() || bytes.len() > MAX_ICON_ENTRY_BYTES {
        return Err(DeviceError::new(DeviceErrorCode::ApkLimitExceeded));
    }
    let reader = match ImageReader::new(Cursor::new(bytes)).with_guessed_format() {
        Ok(reader) => reader,
        Err(_) => return Ok(None),
    };
    let (width, height) = reader
        .into_dimensions()
        .map_err(|_| DeviceError::new(DeviceErrorCode::ApkMalformed))?;
    if width == 0
        || height == 0
        || width > MAX_ICON_DIMENSION
        || height > MAX_ICON_DIMENSION
        || u64::from(width) * u64::from(height) > MAX_ICON_PIXELS
    {
        return Err(DeviceError::new(DeviceErrorCode::ApkLimitExceeded));
    }
    let mut reader = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|_| DeviceError::new(DeviceErrorCode::ApkMalformed))?;
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_ICON_DIMENSION);
    limits.max_image_height = Some(MAX_ICON_DIMENSION);
    limits.max_alloc = Some(MAX_ICON_PIXELS * 8);
    reader.limits(limits);
    let image = reader
        .decode()
        .map_err(|_| DeviceError::new(DeviceErrorCode::ApkMalformed))?;
    let (width, height) = image.dimensions();
    if width == 0
        || height == 0
        || width > MAX_ICON_DIMENSION
        || height > MAX_ICON_DIMENSION
        || u64::from(width) * u64::from(height) > MAX_ICON_PIXELS
    {
        return Err(DeviceError::new(DeviceErrorCode::ApkLimitExceeded));
    }
    Ok(Some(image.to_rgba8()))
}

fn adaptive_layer_canvas(image: &RgbaImage) -> RgbaImage {
    let (width, height) = image.dimensions();
    let scale = MAX_ICON_DIMENSION as f32 / width.max(height) as f32;
    let resized_width = ((width as f32 * scale).round() as u32).max(1);
    let resized_height = ((height as f32 * scale).round() as u32).max(1);
    let resized = image::imageops::resize(
        image,
        resized_width,
        resized_height,
        image::imageops::FilterType::Lanczos3,
    );
    let mut canvas = RgbaImage::new(MAX_ICON_DIMENSION, MAX_ICON_DIMENSION);
    image::imageops::overlay(
        &mut canvas,
        &resized,
        i64::from((MAX_ICON_DIMENSION - resized_width) / 2),
        i64::from((MAX_ICON_DIMENSION - resized_height) / 2),
    );
    canvas
}

fn icon_from_image(
    image: DynamicImage,
    adaptive: bool,
) -> Result<ApplicationIconMetadata, DeviceError> {
    let rgba = image.to_rgba8();
    if rgba.pixels().all(|pixel| pixel[3] == 0) {
        return Ok(ApplicationIconMetadata {
            state: ApplicationIconState::FullyTransparent,
            adaptive,
            data_url: None,
        });
    }
    let (width, height) = rgba.dimensions();
    let scale =
        (THUMBNAIL_DIMENSION as f32 / width as f32).min(THUMBNAIL_DIMENSION as f32 / height as f32);
    let resized_width = ((width as f32 * scale).round() as u32).clamp(1, THUMBNAIL_DIMENSION);
    let resized_height = ((height as f32 * scale).round() as u32).clamp(1, THUMBNAIL_DIMENSION);
    let resized = image::imageops::resize(
        &rgba,
        resized_width,
        resized_height,
        image::imageops::FilterType::Lanczos3,
    );
    let mut thumbnail = RgbaImage::new(THUMBNAIL_DIMENSION, THUMBNAIL_DIMENSION);
    image::imageops::overlay(
        &mut thumbnail,
        &resized,
        i64::from((THUMBNAIL_DIMENSION - resized_width) / 2),
        i64::from((THUMBNAIL_DIMENSION - resized_height) / 2),
    );
    let mut output = Cursor::new(Vec::new());
    DynamicImage::ImageRgba8(thumbnail)
        .write_to(&mut output, ImageFormat::Png)
        .map_err(|_| DeviceError::new(DeviceErrorCode::ApkMalformed))?;
    let bytes = output.into_inner();
    if bytes.len() > MAX_ICON_OUTPUT_BYTES {
        return Err(DeviceError::new(DeviceErrorCode::ApkLimitExceeded));
    }
    let data_url = format!(
        "data:image/png;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(bytes)
    );
    Ok(ApplicationIconMetadata {
        state: ApplicationIconState::Available,
        adaptive,
        data_url: Some(data_url),
    })
}

fn parse_adaptive_layers(tree: &str) -> Option<(String, String)> {
    #[derive(Clone, Copy)]
    enum Layer {
        Background,
        Foreground,
    }
    let mut current = None;
    let mut background = None;
    let mut foreground = None;
    for line in tree.lines() {
        let trimmed = line.trim_start();
        if let Some(node) = trimmed.strip_prefix("E:") {
            let node = node.split_whitespace().next().unwrap_or_default();
            current = match node {
                "background" => Some(Layer::Background),
                "foreground" => Some(Layer::Foreground),
                _ => None,
            };
            continue;
        }
        if !trimmed.starts_with("A:") || !trimmed.contains("drawable") {
            continue;
        }
        let Some((_, value)) = trimmed.split_once('=') else {
            continue;
        };
        let value = value
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .split_whitespace()
            .next()
            .unwrap_or_default();
        if value.is_empty() {
            continue;
        }
        let value = if value.starts_with("0x") {
            format!("@{value}")
        } else {
            value.to_owned()
        };
        match current {
            Some(Layer::Background) if background.is_none() => background = Some(value),
            Some(Layer::Foreground) if foreground.is_none() => foreground = Some(value),
            _ => {}
        }
    }
    Some((background?, foreground?))
}

#[cfg(test)]
fn parse_resource_values(output: &str) -> Result<HashMap<String, String>, DeviceError> {
    let mut values = HashMap::new();
    let mut current_keys: Vec<String> = Vec::new();
    let mut resource_count = 0usize;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("resource ") {
            resource_count += 1;
            if resource_count > MAX_RESOURCE_TABLE_ENTRIES {
                return Err(DeviceError::new(DeviceErrorCode::ApkLimitExceeded));
            }
            current_keys.clear();
            let mut fields = rest.split_whitespace();
            if let Some(id) = fields.next().filter(|id| valid_resource_id(id)) {
                current_keys.push(id.to_owned());
                if let Some(name) = fields.next().filter(|name| valid_resource_name(name)) {
                    current_keys.extend(resource_name_keys(name));
                }
            }
            continue;
        }
        if current_keys.is_empty() {
            continue;
        }
        if let Some(value) = parse_resource_value(trimmed) {
            for key in &current_keys {
                values.entry(key.clone()).or_insert_with(|| value.clone());
            }
        }
    }
    Ok(values)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ResourceScanLimit {
    observed: usize,
    limit: usize,
}

/// Resolve only resource keys referenced by the selected icon. Each lookup
/// pass is capped at the existing entry limit; successful early matches stop
/// scanning before unrelated rows consume that budget.
fn parse_requested_resource_values(
    output: &str,
    requested: &[String],
) -> Result<HashMap<String, String>, ResourceScanLimit> {
    const MAX_REFERENCE_DEPTH: usize = 8;
    let mut pending = requested.to_vec();
    let mut resources = HashMap::new();

    for _ in 0..=MAX_REFERENCE_DEPTH {
        let missing = pending
            .iter()
            .filter(|key| {
                let normalized = key.strip_prefix('@').unwrap_or(key);
                !resources.contains_key(*key) && !resources.contains_key(normalized)
            })
            .cloned()
            .collect::<HashSet<_>>();
        if missing.is_empty() {
            return Ok(resources);
        }

        let mut current_keys = Vec::<String>::new();
        let mut current_is_requested = false;
        let mut scanned = 0usize;
        let mut found_all = false;
        for line in output.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("resource ") {
                scanned += 1;
                if scanned > MAX_RESOURCE_TABLE_ENTRIES {
                    return Err(ResourceScanLimit {
                        observed: scanned,
                        limit: MAX_RESOURCE_TABLE_ENTRIES,
                    });
                }
                current_keys.clear();
                let mut fields = rest.split_whitespace();
                if let Some(id) = fields.next().filter(|id| valid_resource_id(id)) {
                    current_keys.push(id.to_owned());
                    current_keys.push(format!("@{id}"));
                    if let Some(name) = fields.next().filter(|name| valid_resource_name(name)) {
                        current_keys.extend(resource_name_keys(name));
                    }
                }
                current_is_requested = current_keys.iter().any(|key| missing.contains(key));
                continue;
            }
            if !current_is_requested {
                continue;
            }
            let Some(value) = parse_resource_value(trimmed) else {
                continue;
            };
            for key in &current_keys {
                if missing.contains(key) {
                    resources
                        .entry(key.clone())
                        .or_insert_with(|| value.clone());
                }
            }
            if value.starts_with('@') && valid_resource_reference(&value) {
                pending.push(value);
            }
            current_is_requested = false;
            found_all = missing.iter().all(|key| {
                let normalized = key.strip_prefix('@').unwrap_or(key);
                resources.contains_key(key) || resources.contains_key(normalized)
            });
            if found_all {
                break;
            }
        }
        if pending.iter().all(|key| {
            let normalized = key.strip_prefix('@').unwrap_or(key);
            resources.contains_key(key) || resources.contains_key(normalized)
        }) {
            return Ok(resources);
        }
        if !found_all && scanned < MAX_RESOURCE_TABLE_ENTRIES {
            // A complete bounded dump did not contain one or more referenced
            // resources. Preserve the absence; rendering will report the icon
            // as unsupported instead of claiming a successful extraction.
            return Ok(resources);
        }
    }
    Ok(resources)
}

fn vector_resource_references(tree: &str) -> Vec<String> {
    tree.lines()
        .filter_map(|line| {
            let (name, value) = parse_android_attribute(line.trim_start())?;
            if !matches!(name, "fillColor" | "strokeColor") {
                return None;
            }
            let value = unquote_attribute(value);
            valid_resource_reference(value).then(|| value.to_owned())
        })
        .take(64)
        .collect()
}

fn is_framework_resource(reference: &str) -> bool {
    let Some(reference) = reference.strip_prefix('@') else {
        return false;
    };
    reference.starts_with("android:")
        || (valid_resource_id(reference) && reference.starts_with("0x01"))
}

fn parse_resource_value(line: &str) -> Option<String> {
    if let Some((_, value)) = line.split_once("(file)") {
        let value = quoted_or_first_token(value.trim())?;
        return valid_resource_path(value).then(|| value.to_owned());
    }
    if let Some((_, value)) = line.split_once("(color)") {
        let value = value.split_whitespace().next()?;
        return parse_color(value).map(|_| value.to_owned());
    }
    if let Some((_, value)) = line.split_once("(reference)") {
        let value = value.split_whitespace().next()?;
        return valid_resource_reference(value).then(|| value.to_owned());
    }

    // Accept the older AAPT-style rendering as a bounded compatibility fallback.
    if let Some(start) = line.find("path=\"") {
        let rest = &line[start + 6..];
        let end = rest.find('"')?;
        let value = &rest[..end];
        return valid_resource_path(value).then(|| value.to_owned());
    }
    if let Some(start) = line.find("value=") {
        let value = quoted_or_first_token(line[start + 6..].trim())?;
        if parse_color(value).is_some() || valid_resource_reference(value) {
            return Some(value.to_owned());
        }
    }
    None
}

fn quoted_or_first_token(value: &str) -> Option<&str> {
    if let Some(rest) = value.strip_prefix('"') {
        return rest.split_once('"').map(|(value, _)| value);
    }
    if let Some(rest) = value.strip_prefix('\'') {
        return rest.split_once('\'').map(|(value, _)| value);
    }
    value.split_whitespace().next()
}

fn valid_resource_id(value: &str) -> bool {
    value.starts_with("0x")
        && value.len() == 10
        && value[2..].bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_resource_name(value: &str) -> bool {
    let value = value.rsplit_once(':').map_or(value, |(_, name)| name);
    let Some((kind, name)) = value.split_once('/') else {
        return false;
    };
    !kind.is_empty()
        && !name.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_./-".contains(&byte))
}

fn resource_name_keys(name: &str) -> Vec<String> {
    let tail = name.rsplit_once(':').map_or(name, |(_, tail)| tail);
    vec![
        tail.to_owned(),
        format!("@{tail}"),
        name.to_owned(),
        format!("@{name}"),
    ]
}

fn valid_resource_reference(value: &str) -> bool {
    let Some(reference) = value.strip_prefix('@') else {
        return false;
    };
    if valid_resource_id(reference) {
        return true;
    }
    valid_resource_name(reference)
}

fn resolve_resource_value(value: &str, resources: &HashMap<String, String>) -> String {
    let mut current = value.to_owned();
    for _ in 0..8 {
        let Some(id) = current.strip_prefix('@') else {
            break;
        };
        let Some(next) = resources.get(&current).or_else(|| resources.get(id)) else {
            break;
        };
        if *next == current {
            break;
        }
        current = next.clone();
    }
    current
}

fn parse_color(value: &str) -> Option<Rgba<u8>> {
    let value = value
        .strip_prefix('#')
        .or_else(|| value.strip_prefix("0x"))?;
    if !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let number = u32::from_str_radix(value, 16).ok()?;
    match value.len() {
        3 => {
            let red = u8::from_str_radix(&value[0..1], 16).ok()? * 17;
            let green = u8::from_str_radix(&value[1..2], 16).ok()? * 17;
            let blue = u8::from_str_radix(&value[2..3], 16).ok()? * 17;
            Some(Rgba([red, green, blue, 255]))
        }
        4 => {
            let alpha = u8::from_str_radix(&value[0..1], 16).ok()? * 17;
            let red = u8::from_str_radix(&value[1..2], 16).ok()? * 17;
            let green = u8::from_str_radix(&value[2..3], 16).ok()? * 17;
            let blue = u8::from_str_radix(&value[3..4], 16).ok()? * 17;
            Some(Rgba([red, green, blue, alpha]))
        }
        6 => Some(Rgba([
            (number >> 16) as u8,
            (number >> 8) as u8,
            number as u8,
            255,
        ])),
        8 => Some(Rgba([
            (number >> 16) as u8,
            (number >> 8) as u8,
            number as u8,
            (number >> 24) as u8,
        ])),
        _ => None,
    }
}

#[derive(Default)]
struct VectorPath {
    data: Option<String>,
    fill: Option<String>,
    fill_alpha: f32,
    stroke: Option<String>,
    stroke_alpha: f32,
    stroke_width: Option<f32>,
    even_odd: bool,
}

fn render_vector(tree: &str, resources: &HashMap<String, String>) -> Option<RgbaImage> {
    if !tree
        .lines()
        .any(|line| line.trim_start().starts_with("E: vector"))
        || [
            "android:rotation(",
            "android:translateX(",
            "android:translateY(",
            "android:scaleX(",
            "android:scaleY(",
            "android:pivotX(",
            "android:pivotY(",
        ]
        .iter()
        .any(|attribute| tree.contains(attribute))
    {
        return None;
    }

    let mut viewport_width = None;
    let mut viewport_height = None;
    let mut paths = Vec::new();
    let mut current_path: Option<VectorPath> = None;
    for line in tree.lines() {
        let trimmed = line.trim_start();
        if let Some(node) = trimmed.strip_prefix("E:") {
            if let Some(path) = current_path.take() {
                paths.push(path);
            }
            if node.split_whitespace().next() == Some("path") {
                current_path = Some(VectorPath {
                    fill_alpha: 1.0,
                    stroke_alpha: 1.0,
                    ..VectorPath::default()
                });
            }
            continue;
        }
        let Some((attribute, raw_value)) = parse_android_attribute(trimmed) else {
            continue;
        };
        let value = unquote_attribute(raw_value);
        if let Some(path) = current_path.as_mut() {
            match attribute {
                "pathData" => path.data = Some(value.to_owned()),
                "fillColor" => path.fill = Some(value.to_owned()),
                "fillAlpha" => path.fill_alpha = value.parse::<f32>().ok()?,
                "strokeColor" => path.stroke = Some(value.to_owned()),
                "strokeAlpha" => path.stroke_alpha = value.parse::<f32>().ok()?,
                "strokeWidth" => {
                    path.stroke_width = Some(value.trim_end_matches("dp").parse().ok()?)
                }
                "fillType" => path.even_odd = value.contains("evenOdd") || value == "1",
                _ => {}
            }
        } else {
            match attribute {
                "viewportWidth" => viewport_width = value.parse::<f32>().ok(),
                "viewportHeight" => viewport_height = value.parse::<f32>().ok(),
                _ => {}
            }
        }
    }
    if let Some(path) = current_path {
        paths.push(path);
    }
    let width =
        viewport_width.filter(|value| value.is_finite() && *value > 0.0 && *value <= 4096.0)?;
    let height =
        viewport_height.filter(|value| value.is_finite() && *value > 0.0 && *value <= 4096.0)?;
    if paths.is_empty() || paths.len() > 100 {
        return None;
    }

    let mut svg = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{MAX_ICON_DIMENSION}\" height=\"{MAX_ICON_DIMENSION}\" viewBox=\"0 0 {width} {height}\">"
    );
    for mut path in paths {
        let data = path.data.take()?;
        if !valid_vector_path(&data) {
            return None;
        }
        svg.push_str("<path d=\"");
        svg.push_str(&data);
        svg.push('"');
        if let Some(fill) = path.fill {
            let fill = resolve_resource_value(&fill, resources);
            let (color, alpha) = svg_color(&fill)?;
            svg.push_str(&format!(
                " fill=\"{color}\" fill-opacity=\"{}\"",
                alpha * path.fill_alpha
            ));
        } else {
            svg.push_str(" fill=\"none\"");
        }
        if let Some(stroke) = path.stroke {
            let stroke = resolve_resource_value(&stroke, resources);
            let (color, alpha) = svg_color(&stroke)?;
            svg.push_str(&format!(
                " stroke=\"{color}\" stroke-opacity=\"{}\"",
                alpha * path.stroke_alpha
            ));
            if let Some(width) = path
                .stroke_width
                .filter(|value| value.is_finite() && *value > 0.0 && *value <= 256.0)
            {
                svg.push_str(&format!(" stroke-width=\"{width}\""));
            }
        }
        if path.even_odd {
            svg.push_str(" fill-rule=\"evenodd\"");
        }
        svg.push_str("/>");
        if svg.len() > MAX_ICON_OUTPUT_BYTES {
            return None;
        }
    }
    svg.push_str("</svg>");
    render_sanitized_svg(&svg)
}

fn parse_android_attribute(line: &str) -> Option<(&str, &str)> {
    let rest = line.strip_prefix("A:")?.trim_start();
    let (key, value) = rest.split_once('=')?;
    let key = key.trim();
    let key = key.strip_prefix("android:")?;
    let name_end = key.find('(').unwrap_or(key.len());
    Some((&key[..name_end], value.trim()))
}

fn unquote_attribute(value: &str) -> &str {
    let value = value.trim();
    if (value.starts_with('\'') && value.ends_with('\''))
        || (value.starts_with('"') && value.ends_with('"'))
    {
        &value[1..value.len().saturating_sub(1)]
    } else {
        value
    }
}

fn valid_vector_path(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 8192
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || b"MmZzLlHhVvCcSsQqTtAaEe+-,. \t\r\n".contains(&byte)
        })
}

fn svg_color(value: &str) -> Option<(String, f32)> {
    let rgba = parse_color(value)?;
    let color = format!("#{:02x}{:02x}{:02x}", rgba[0], rgba[1], rgba[2]);
    Some((color, f32::from(rgba[3]) / 255.0))
}

fn render_sanitized_svg(svg: &str) -> Option<RgbaImage> {
    if svg.len() > MAX_ICON_OUTPUT_BYTES {
        return None;
    }
    let tree = resvg::usvg::Tree::from_str(svg, &resvg::usvg::Options::default()).ok()?;
    let mut pixmap = resvg::tiny_skia::Pixmap::new(MAX_ICON_DIMENSION, MAX_ICON_DIMENSION)?;
    resvg::render(
        &tree,
        resvg::tiny_skia::Transform::identity(),
        &mut pixmap.as_mut(),
    );
    let mut data = pixmap.data().to_vec();
    let (pixels, _remainder) = data.as_chunks_mut::<4>();
    for pixel in pixels {
        let alpha = u16::from(pixel[3]);
        for channel in &mut pixel[..3] {
            *channel = u16::from(*channel)
                .checked_mul(255)
                .and_then(|value| value.checked_div(alpha))
                .unwrap_or(0)
                .min(255) as u8;
        }
    }
    RgbaImage::from_raw(MAX_ICON_DIMENSION, MAX_ICON_DIMENSION, data)
}

#[cfg(test)]
fn read_signing_certificates(apk: &[u8]) -> Observation<Vec<SigningCertificateMetadata>> {
    let Ok(staged) = StagedApk::create() else {
        return Observation::Unknown;
    };
    if fs::write(staged.path(), apk).is_err() {
        return Observation::Unknown;
    }
    read_signing_certificates_file(staged.path())
}

fn read_signing_certificates_file(path: &Path) -> Observation<Vec<SigningCertificateMetadata>> {
    let result = std::panic::catch_unwind(|| {
        let metadata = fs::symlink_metadata(path).ok()?;
        if !metadata.file_type().is_file() || metadata.len() > MAX_APK_BYTES as u64 {
            return None;
        }
        let archive = SignatureArchive::from_reader(File::open(path).ok()?).ok()?;
        if !v1_signature_entries_bounded(&archive) {
            return None;
        }
        let mut signatures = archive.get_signatures_other().ok()?;
        if let Ok(Some(v1)) = archive.get_signature_v1() {
            signatures.push(v1);
        }
        let mut output = Vec::new();
        for signature in signatures {
            let (scheme, certs) = match signature {
                Signature::V1(certs) => ("v1", certs),
                Signature::V2(certs) => ("v2", certs),
                Signature::V3(certs) => ("v3", certs),
                Signature::V31(certs) => ("v3.1", certs),
                Signature::V32(certs) => ("v3.2", certs),
                _ => continue,
            };
            for certificate in certs {
                if output.len() >= MAX_CERTIFICATES {
                    return None;
                }
                output.push(SigningCertificateMetadata {
                    scheme: scheme.to_owned(),
                    subject: limit_text(&certificate.subject, 512),
                    issuer: limit_text(&certificate.issuer, 512),
                    valid_from: limit_text(&certificate.valid_from, 64),
                    valid_until: limit_text(&certificate.valid_until, 64),
                    sha256_fingerprint: limit_text(&certificate.sha256_fingerprint, 96),
                });
            }
        }
        Some(output)
    });
    match result {
        Ok(Some(certificates)) if certificates.is_empty() => Observation::Unavailable,
        Ok(Some(certificates)) => Observation::Available(certificates),
        _ => Observation::Unknown,
    }
}

fn v1_signature_entries_bounded(archive: &SignatureArchive) -> bool {
    let mut count = 0usize;
    let mut total = 0usize;
    for name in archive.namelist().filter(|name| {
        name.strip_prefix("META-INF/").is_some_and(|rest| {
            !rest.contains('/')
                && (rest.ends_with(".RSA") || rest.ends_with(".DSA") || rest.ends_with(".EC"))
        })
    }) {
        let stem = &name[..name.rfind('.').unwrap_or(name.len())];
        if !archive.contains(&format!("{stem}.SF")) {
            continue;
        }
        count += 1;
        if count > MAX_CERTIFICATES {
            return false;
        }
        let Some(info) = archive.entry_info(name) else {
            return false;
        };
        let Ok(uncompressed) = usize::try_from(info.uncompressed_size) else {
            return false;
        };
        let Ok(compressed) = usize::try_from(info.compressed_size) else {
            return false;
        };
        if uncompressed > MAX_V1_SIGNATURE_ENTRY_BYTES || compressed > MAX_V1_SIGNATURE_ENTRY_BYTES
        {
            return false;
        }
        let Some(next_total) = total.checked_add(uncompressed) else {
            return false;
        };
        total = next_total;
        if total > MAX_V1_SIGNATURE_TOTAL_BYTES {
            return false;
        }
    }
    true
}

fn run_aapt2(
    executable: &Path,
    prefix: &[&str],
    apk_path: &Path,
    suffix: &[&str],
    max_output: usize,
    timeout: Duration,
    cancellation: &CancellationToken,
) -> Result<Vec<u8>, DeviceError> {
    if cancellation.is_cancelled() {
        return Err(DeviceError::new(if cancellation.is_timed_out() {
            DeviceErrorCode::TimedOut
        } else {
            DeviceErrorCode::Cancelled
        }));
    }
    let mut command = Command::new(executable);
    command.args(aapt2_arguments(prefix, apk_path, suffix));
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear();
    if let Some(parent) = executable.parent() {
        command.current_dir(parent);
    }
    let mut child = command
        .spawn()
        .map_err(|_| DeviceError::new(DeviceErrorCode::BuildToolFailed))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| DeviceError::new(DeviceErrorCode::BuildToolFailed))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| DeviceError::new(DeviceErrorCode::BuildToolFailed))?;
    let exceeded = Arc::new(AtomicBool::new(false));
    let out_exceeded = Arc::clone(&exceeded);
    let out_thread = thread::spawn(move || read_bounded(stdout, max_output, out_exceeded));
    let err_exceeded = Arc::clone(&exceeded);
    let err_thread = thread::spawn(move || read_bounded(stderr, max_output, err_exceeded));
    let started = Instant::now();
    loop {
        if cancellation.is_cancelled() {
            let _ = terminate(&mut child);
            let _ = out_thread.join();
            let _ = err_thread.join();
            return Err(DeviceError::new(if cancellation.is_timed_out() {
                DeviceErrorCode::TimedOut
            } else {
                DeviceErrorCode::Cancelled
            }));
        }
        if started.elapsed() >= timeout {
            let _ = terminate(&mut child);
            let _ = out_thread.join();
            let _ = err_thread.join();
            return Err(DeviceError::new(DeviceErrorCode::TimedOut));
        }
        if exceeded.load(Ordering::SeqCst) {
            let _ = terminate(&mut child);
            let _ = out_thread.join();
            let _ = err_thread.join();
            return Err(DeviceError::new(DeviceErrorCode::ApkLimitExceeded));
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout = out_thread
                    .join()
                    .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?
                    .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?;
                let _stderr = err_thread
                    .join()
                    .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?
                    .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?;
                if !status.success() {
                    return Err(DeviceError::new(DeviceErrorCode::BuildToolFailed));
                }
                return Ok(stdout);
            }
            Ok(None) => thread::sleep(CHILD_POLL_INTERVAL),
            Err(_) => {
                let _ = terminate(&mut child);
                let _ = out_thread.join();
                let _ = err_thread.join();
                return Err(DeviceError::new(DeviceErrorCode::BuildToolFailed));
            }
        }
    }
}

fn aapt2_arguments(prefix: &[&str], apk_path: &Path, suffix: &[&str]) -> Vec<OsString> {
    prefix
        .iter()
        .map(OsString::from)
        .chain(std::iter::once(apk_path.as_os_str().to_owned()))
        .chain(suffix.iter().map(OsString::from))
        .collect()
}

fn read_bounded<R: Read>(
    reader: R,
    limit: usize,
    exceeded: Arc<AtomicBool>,
) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(limit.min(8192));
    reader
        .take(limit.saturating_add(1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        exceeded.store(true, Ordering::SeqCst);
        bytes.truncate(limit);
    }
    Ok(bytes)
}

fn terminate(child: &mut Child) -> Result<(), ()> {
    let _ = child.kill();
    child.wait().map(|_| ()).map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn aapt2_dump_options_precede_the_apk_and_resource_values_are_default() {
        let resources = aapt2_arguments(&["dump", "resources"], Path::new("sample.apk"), &[])
            .into_iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert_eq!(resources, ["dump", "resources", "sample.apk"]);

        let xmltree = aapt2_arguments(
            &["dump", "xmltree", "--file", "res/drawable/icon.xml"],
            Path::new("sample.apk"),
            &[],
        )
        .into_iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
        assert_eq!(
            xmltree,
            [
                "dump",
                "xmltree",
                "--file",
                "res/drawable/icon.xml",
                "sample.apk"
            ]
        );
    }

    struct TestSdkRoot(PathBuf);

    impl TestSdkRoot {
        fn new() -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
            let root = env::temp_dir().join(format!(
                "sairtrace-apk-sdk-test-{}-{nanos:x}-{id:x}",
                std::process::id()
            ));
            fs::create_dir(&root).expect("create test SDK root");
            Self(root)
        }

        fn add_tool(&self, version: &str) -> PathBuf {
            let directory = self.0.join("build-tools").join(version);
            fs::create_dir_all(&directory).expect("create Build-Tools version directory");
            let name = if cfg!(windows) { "aapt2.exe" } else { "aapt2" };
            let executable = directory.join(name);
            fs::write(&executable, b"test-only tool placeholder")
                .expect("write placeholder used only for path discovery");
            executable.canonicalize().expect("canonicalize placeholder")
        }
    }

    impl Drop for TestSdkRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn discovers_only_absolute_sdk_build_tools_and_prefers_newest_numeric_version() {
        let sdk = TestSdkRoot::new();
        sdk.add_tool("35.0.0");
        let newest = sdk.add_tool("36.0.0");
        fs::create_dir_all(sdk.0.join("build-tools").join("preview"))
            .expect("create non-numeric version directory");
        let roots = SdkRoots(vec![sdk.0.clone()]);
        assert_eq!(locate_aapt2(&roots).expect("installed AAPT2 path"), newest);
        assert_eq!(
            locate_aapt2(&SdkRoots(vec![PathBuf::from("relative-sdk-root")]))
                .expect_err("relative SDK roots are not accepted")
                .code,
            DeviceErrorCode::ApkToolsNotFound
        );
    }
    use image::Rgba;
    use zip::{ZipWriter, write::SimpleFileOptions};

    fn make_png(width: u32, height: u32, pixel: Rgba<u8>) -> Vec<u8> {
        let image = RgbaImage::from_pixel(width, height, pixel);
        let mut output = Cursor::new(Vec::new());
        DynamicImage::ImageRgba8(image)
            .write_to(&mut output, ImageFormat::Png)
            .expect("encode PNG fixture");
        output.into_inner()
    }

    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        for (name, bytes) in entries {
            zip.start_file(*name, SimpleFileOptions::default())
                .expect("start ZIP entry");
            zip.write_all(bytes).expect("write ZIP entry");
        }
        zip.finish().expect("finish ZIP fixture").into_inner()
    }

    #[test]
    fn parses_manifest_fields_and_localized_labels_with_distinct_empty_states() {
        let output = br#"package: name='com.example.app' versionCode='42' versionName='O\'Reilly' split='config.en'
sdkVersion:'23'
targetSdkVersion:'35'
application-label:'Default'
application-label-en-US:'Example App'
application-label-fr:'   '
application-label-de:''
application-icon-xxxhdpi:'res/mipmap-xxxhdpi/icon.webp'
"#;
        let parsed = parse_badging(output).expect("valid AAPT2 badging output");
        assert_eq!(parsed.package_id.as_deref(), Some("com.example.app"));
        assert_eq!(parsed.split_name.as_deref(), Some("config.en"));
        assert_eq!(
            parsed.version_name,
            Observation::Available("O'Reilly".into())
        );
        assert_eq!(parsed.version_code, Observation::Available(42));
        assert_eq!(parsed.minimum_sdk, Observation::Available(23));
        assert_eq!(parsed.target_sdk, Observation::Available(35));
        assert_eq!(
            parsed.icon_path.as_deref(),
            Some("res/mipmap-xxxhdpi/icon.webp")
        );
        assert_eq!(parsed.labels.len(), 4);
        assert_eq!(
            parsed
                .labels
                .iter()
                .find(|label| label.locale == "fr")
                .unwrap()
                .state,
            ApplicationLabelState::WhitespaceOnly
        );
        assert_eq!(
            parsed
                .labels
                .iter()
                .find(|label| label.locale == "de")
                .unwrap()
                .state,
            ApplicationLabelState::Blank
        );
        assert_eq!(
            parsed
                .labels
                .iter()
                .find(|label| label.locale == "en-US")
                .unwrap()
                .state,
            ApplicationLabelState::Available
        );
    }

    #[test]
    fn malformed_or_mismatched_manifest_output_is_rejected() {
        assert_eq!(
            parse_badging(b"package: name='../outside' versionCode='1'\n")
                .expect_err("unsafe package id")
                .code,
            DeviceErrorCode::ApkMalformed
        );
        assert_eq!(
            parse_badging(
                b"package: name='com.example.first'\npackage: name='com.example.second'\n"
            )
            .expect_err("ambiguous repeated manifest data")
            .code,
            DeviceErrorCode::ApkMalformed
        );
    }

    #[test]
    fn archive_reader_bounds_entries_and_rejects_traversal_names() {
        let icon = make_png(2, 2, Rgba([10, 20, 30, 255]));
        let apk = make_zip(&[("res/drawable/icon.png", &icon)]);
        validate_zip_index(&apk).expect("valid ZIP directory");
        assert_eq!(read_zip_entry(&apk, "res/drawable/icon.png").unwrap(), icon);
        assert!(!valid_resource_path("res/../private.png"));
        assert!(!valid_resource_path("res\\drawable\\icon.png"));
        assert_eq!(
            read_zip_entry(&apk, "res/../private.png")
                .expect_err("unsafe resource path")
                .code,
            DeviceErrorCode::ApkMalformed
        );
        assert_eq!(
            validate_zip_index(b"not an APK")
                .expect_err("corrupt archive")
                .code,
            DeviceErrorCode::ApkMalformed
        );
    }

    #[test]
    fn oversized_entry_is_rejected_before_decompression_and_transparent_icons_are_descriptive() {
        let oversized = vec![0u8; MAX_ICON_ENTRY_BYTES + 1];
        let apk = make_zip(&[("res/drawable/large.png", &oversized)]);
        assert_eq!(
            read_zip_entry(&apk, "res/drawable/large.png")
                .expect_err("large uncompressed resource")
                .code,
            DeviceErrorCode::ApkLimitExceeded
        );

        let transparent = make_png(4, 4, Rgba([255, 0, 0, 0]));
        let result = raster_icon(&transparent, false).expect("decode transparent image");
        assert_eq!(result.state, ApplicationIconState::FullyTransparent);
        assert!(result.data_url.is_none());

        let visible = make_png(4, 4, Rgba([20, 40, 60, 255]));
        let result = raster_icon(&visible, false).expect("decode visible image");
        assert_eq!(result.state, ApplicationIconState::Available);
        assert!(
            result
                .data_url
                .as_deref()
                .unwrap()
                .starts_with("data:image/png;base64,")
        );
    }

    #[test]
    fn adaptive_raster_layers_are_centered_on_a_bounded_square_canvas() {
        let layer = RgbaImage::from_pixel(2, 4, Rgba([20, 40, 60, 255]));
        let canvas = adaptive_layer_canvas(&layer);
        assert_eq!(
            canvas.dimensions(),
            (MAX_ICON_DIMENSION, MAX_ICON_DIMENSION)
        );
        assert_eq!(canvas.get_pixel(0, 256)[3], 0);
        assert_eq!(canvas.get_pixel(128, 256), &Rgba([20, 40, 60, 255]));
    }

    #[test]
    fn excessive_image_dimensions_and_malformed_pixels_do_not_allocate_thumbnails() {
        let wide = make_png(MAX_ICON_DIMENSION + 1, 1, Rgba([0, 0, 0, 255]));
        assert_eq!(
            decode_raster(&wide).expect_err("dimension cap").code,
            DeviceErrorCode::ApkLimitExceeded
        );
        assert_eq!(
            raster_icon(b"not an image", false).unwrap().state,
            ApplicationIconState::Unknown
        );
    }

    #[test]
    fn adaptive_layer_and_resource_references_are_parsed_without_path_interpolation() {
        let tree = "E: adaptive-icon (line=1)\n E: background (line=2)\n  A: android:drawable(0x01010199)=@0x7f060001\n E: foreground (line=3)\n  A: android:drawable(0x01010199)=@0x7f080001\n";
        let (background, foreground) = parse_adaptive_layers(tree).expect("adaptive layers");
        assert_eq!(background, "@0x7f060001");
        assert_eq!(foreground, "@0x7f080001");
        let resources = parse_resource_values(
            "Package name=com.example\n type color id=06 entryCount=1\n  resource 0x7f060001 com.example:color/background\n   () (color) #ff00aa11\n type drawable id=08 entryCount=3\n  resource 0x7f080001 com.example:drawable/foreground\n   () (file) \"res/drawable/foreground.png\"\n  resource 0x7f080002 com.example:drawable/background_alias\n   () (reference) @color/background\n  resource 0x7f080003 com.example:drawable/foreground_alias\n   () (reference) @0x7f080001\n",
        )
        .expect("bounded table output");
        assert_eq!(resolve_resource_value(&background, &resources), "#ff00aa11");
        assert_eq!(
            resolve_resource_value(&foreground, &resources),
            "res/drawable/foreground.png"
        );
        assert_eq!(
            resolve_resource_value("@drawable/background_alias", &resources),
            "#ff00aa11"
        );
        assert_eq!(
            resolve_resource_value("@drawable/foreground_alias", &resources),
            "res/drawable/foreground.png"
        );
        assert_eq!(parse_color("#abc"), Some(Rgba([0xaa, 0xbb, 0xcc, 255])));
        assert_eq!(parse_color("#ggg"), None);
        assert!(
            parse_resource_values(
                "resource 0x7f080004 drawable/hostile\n () (file) \"res/../secret.png\"\n"
            )
            .expect("invalid path is ignored")
            .is_empty()
        );
        let excessive_table =
            "resource 0x7f080004 drawable/hostile\n".repeat(MAX_RESOURCE_TABLE_ENTRIES + 1);
        assert_eq!(
            parse_resource_values(&excessive_table)
                .expect_err("resource entry cap")
                .code,
            DeviceErrorCode::ApkLimitExceeded
        );
    }

    #[test]
    fn selective_resource_lookup_stops_before_unrelated_chrome_scale_rows() {
        let mut dump = String::new();
        for entry in 1..=22_926 {
            if entry == 13_835 {
                dump.push_str(
                    "resource 0x7f09089d com.example:drawable/icon_background\n () (file) \"res/drawable/background.webp\"\n",
                );
            } else if entry == 15_166 {
                dump.push_str(
                    "resource 0x7f110002 com.example:drawable/icon_foreground\n () (file) \"res/drawable/foreground.webp\"\n",
                );
            } else {
                dump.push_str(&format!("resource 0x7f000000 drawable/unrelated_{entry}\n"));
            }
        }
        let requested = vec!["@0x7f09089d".into(), "@0x7f110002".into()];
        let resources = parse_requested_resource_values(&dump, &requested)
            .expect("requested entries are before the established scan cap");
        assert_eq!(resources.len(), 2);
        assert_eq!(
            resolve_resource_value("@0x7f09089d", &resources),
            "res/drawable/background.webp"
        );
        assert_eq!(
            resolve_resource_value("@0x7f110002", &resources),
            "res/drawable/foreground.webp"
        );
    }

    #[test]
    fn selective_resource_lookup_reports_a_target_beyond_the_existing_scan_cap() {
        let mut dump = (1..=22_926)
            .map(|entry| format!("resource 0x7f000000 drawable/unrelated_{entry}\n"))
            .collect::<String>();
        dump.push_str(
            "resource 0x7f09089d com.example:drawable/late_icon\n () (file) \"res/drawable/icon.webp\"\n",
        );
        let error = parse_requested_resource_values(&dump, &["@0x7f09089d".into()])
            .expect_err("the lookup must stop at the original 20,000 row bound");
        assert_eq!(error.observed, MAX_RESOURCE_TABLE_ENTRIES + 1);
        assert_eq!(error.limit, MAX_RESOURCE_TABLE_ENTRIES);
    }

    #[test]
    fn framework_resource_references_are_reported_separately_from_package_resources() {
        assert!(is_framework_resource("@0x0106000b"));
        assert!(is_framework_resource("@android:color/white"));
        assert!(!is_framework_resource("@0x7f110002"));
        assert!(!is_framework_resource("@drawable/icon_foreground"));
    }

    #[test]
    fn icon_specific_read_and_format_failures_do_not_discard_other_metadata() {
        for (error_code, expected_warning) in [
            (
                DeviceErrorCode::ApkNotAccessible,
                ApplicationMetadataWarningCode::IconAssetUnavailable,
            ),
            (
                DeviceErrorCode::ApkMalformed,
                ApplicationMetadataWarningCode::IconResourceFormatUnsupported,
            ),
            (
                DeviceErrorCode::BuildToolFailed,
                ApplicationMetadataWarningCode::IconResourceFormatUnsupported,
            ),
        ] {
            let IconReadError::Warning { code, .. } =
                IconReadError::from(DeviceError::new(error_code))
            else {
                panic!("icon-scoped failure should preserve other metadata");
            };
            assert_eq!(code, expected_warning);
        }
        assert!(matches!(
            IconReadError::from(DeviceError::new(DeviceErrorCode::Cancelled)),
            IconReadError::Device(DeviceError {
                code: DeviceErrorCode::Cancelled,
                ..
            })
        ));
    }

    #[test]
    fn staged_apk_zip_validation_and_icon_reads_are_file_backed() {
        let icon = make_png(3, 3, Rgba([1, 2, 3, 255]));
        let apk = make_zip(&[("res/drawable/icon.png", &icon)]);
        let staged = StagedApk::create().expect("private temporary stage");
        fs::write(staged.path(), &apk).expect("write fixture to stage");
        validate_zip_index_file(staged.path()).expect("valid file-backed ZIP index");
        assert_eq!(
            read_zip_entry_file(staged.path(), "res/drawable/icon.png").unwrap(),
            icon
        );
        let path = staged.path().to_owned();
        drop(staged);
        assert!(!path.exists(), "staged APK is removed when its owner drops");
    }

    #[test]
    fn staged_apk_is_removed_after_success_failure_and_cancellation() {
        for (outcome, expected_error) in [
            ("success", None),
            ("failure", Some(DeviceErrorCode::ApkMalformed)),
            ("cancelled", Some(DeviceErrorCode::Cancelled)),
        ] {
            let mut stage_path = None;
            let cancellation = CancellationToken::new();
            if outcome == "cancelled" {
                cancellation.cancel();
            }
            let result = (|| {
                let staged = StagedApk::create()?;
                stage_path = Some(staged.path().to_owned());
                fs::write(staged.path(), b"short-lived test artifact")
                    .map_err(|_| DeviceError::new(DeviceErrorCode::Internal))?;
                if cancellation.is_cancelled() {
                    return Err(DeviceError::new(DeviceErrorCode::Cancelled));
                }
                if outcome == "failure" {
                    return Err(DeviceError::new(DeviceErrorCode::ApkMalformed));
                }
                Ok(())
            })();
            assert_eq!(result.err().map(|error| error.code), expected_error);
            assert!(
                !stage_path
                    .expect("stage created before operation outcome")
                    .exists(),
                "temporary APK stage must be removed after {outcome}"
            );
        }
    }

    #[test]
    fn vector_drawable_is_rendered_from_allowlisted_paths_into_a_bounded_png_thumbnail() {
        let tree = "E: vector (line=1)\n A: android:viewportWidth(0x010103e2)=24.000000\n A: android:viewportHeight(0x010103e3)=24.000000\n E: path (line=2)\n  A: android:pathData(0x01010405)=M 2,2 L 22,2 L 22,22 L 2,22 Z\n  A: android:fillColor(0x010101a5)=#ffff0000\n";
        let rendered = render_vector(tree, &HashMap::new()).expect("valid vector paths");
        assert_eq!(
            rendered.dimensions(),
            (MAX_ICON_DIMENSION, MAX_ICON_DIMENSION)
        );
        assert!(rendered.get_pixel(256, 256)[3] > 0);
        let icon = icon_from_image(DynamicImage::ImageRgba8(rendered), false).unwrap();
        assert_eq!(icon.state, ApplicationIconState::Available);
        assert!(icon.data_url.unwrap().len() <= MAX_ICON_OUTPUT_BYTES * 2);

        let malformed = tree.replace("M 2,2 L 22,2 L 22,22 L 2,22 Z", "M \" onload=1");
        assert!(render_vector(&malformed, &HashMap::new()).is_none());
        let transformed = tree.replace(
            "E: path",
            "E: group\n  A: android:rotation(0x010101b3)=45\n E: path",
        );
        assert!(render_vector(&transformed, &HashMap::new()).is_none());
    }

    #[test]
    fn signing_certificates_are_reported_as_unavailable_for_unsigned_valid_archives() {
        let apk = make_zip(&[("AndroidManifest.xml", b"fixture")]);
        assert_eq!(read_signing_certificates(&apk), Observation::Unavailable);
    }

    #[test]
    fn extracts_descriptive_signer_fields_from_the_attributed_aosp_fixture() {
        let apk = include_bytes!("../tests/fixtures/aosp-v2-signing.apk");
        validate_zip_index(apk).expect("valid AOSP test APK");
        let Observation::Available(certificates) = read_signing_certificates(apk) else {
            panic!("expected descriptive signer certificate fields");
        };
        assert_eq!(certificates.len(), 1);
        assert_eq!(certificates[0].scheme, "v2");
        assert_eq!(certificates[0].subject, "CN=rsa-2048");
        assert!(!certificates[0].sha256_fingerprint.is_empty());
    }

    #[test]
    fn pre_cancelled_analysis_does_not_start_tool_discovery_or_read_apk() {
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let error = ApkAnalyzer::new()
            .analyze_apk(b"invalid", "com.example.app", &cancellation)
            .expect_err("cancellation takes priority");
        assert_eq!(error.code, DeviceErrorCode::Cancelled);
    }

    #[test]
    fn bounded_apk_size_covers_measured_chrome_base_without_unbounded_growth() {
        const GALAXY_A71_CHROME_BASE_APK_BYTES: usize = 230_592_792;
        const {
            assert!(GALAXY_A71_CHROME_BASE_APK_BYTES <= MAX_APK_BYTES);
        }
        assert_eq!(MAX_APK_BYTES, 256 * 1024 * 1024);
    }
}
