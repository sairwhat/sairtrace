use std::collections::{HashMap, HashSet};

use sairtrace_core::{
    application::{
        AndroidUser, AndroidUserId, AndroidUserKind, ApplicationEnabledState, ApplicationKind,
        InstalledApplication, InventoryCompleteness, InventoryIssue, LauncherVisibility,
        Observation,
    },
    device::{DeviceError, DeviceErrorCode},
};

const MAX_USERS: usize = 64;
const MAX_PACKAGES: usize = 4096;
const MAX_PACKAGE_ID_BYTES: usize = 255;
const MAX_VERSION_NAME_BYTES: usize = 256;
const MAX_INSTALLER_ID_BYTES: usize = 255;
const MAX_TIMESTAMP_BYTES: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PackageListEntry {
    pub package_id: String,
    pub version_code: Observation<u64>,
    pub uid: Observation<u32>,
    pub installer_package: Observation<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PackageDumpEntry {
    pub version_name: Observation<String>,
    pub kind: ApplicationKind,
    pub enabled_state: ApplicationEnabledState,
    pub first_install_time: Observation<String>,
    pub last_update_time: Observation<String>,
}

pub(crate) fn parse_users(bytes: &[u8]) -> Result<Vec<AndroidUser>, DeviceError> {
    let output = std::str::from_utf8(bytes)
        .map_err(|_| DeviceError::new(DeviceErrorCode::MalformedResponse))?;
    if !output.lines().any(|line| line.trim() == "Users:") {
        return Err(DeviceError::new(DeviceErrorCode::MalformedResponse));
    }

    let mut users = Vec::new();
    let mut seen = HashSet::new();
    for line in output.lines() {
        let Some(start) = line.find("UserInfo{") else {
            continue;
        };
        let body = &line[start + "UserInfo{".len()..];
        let Some((fields, _)) = body.split_once('}') else {
            return Err(DeviceError::new(DeviceErrorCode::MalformedResponse));
        };
        let mut fields = fields.split(':');
        let id = fields
            .next()
            .and_then(|value| value.parse::<u32>().ok())
            .ok_or_else(|| DeviceError::new(DeviceErrorCode::MalformedResponse))?;
        let flags = fields
            .next_back()
            .ok_or_else(|| DeviceError::new(DeviceErrorCode::MalformedResponse))?;
        let kind = parse_user_kind(id, flags);
        if !seen.insert(id) {
            return Err(DeviceError::new(DeviceErrorCode::MalformedResponse));
        }
        users.push(AndroidUser {
            id: AndroidUserId::from_raw(id),
            kind,
        });
        if users.len() > MAX_USERS {
            return Err(DeviceError::new(DeviceErrorCode::TooManyUsers));
        }
    }
    if users.is_empty() {
        return Err(DeviceError::new(DeviceErrorCode::MalformedResponse));
    }
    users.sort_by_key(|user| user.id);
    Ok(users)
}

fn parse_user_kind(id: u32, flags: &str) -> AndroidUserKind {
    if id == 0 {
        return AndroidUserKind::Primary;
    }
    if let Ok(flags) = flags.parse::<u32>() {
        if flags & 0x20 != 0 {
            AndroidUserKind::ManagedProfile
        } else if flags & 0x04 != 0 {
            AndroidUserKind::Guest
        } else if flags & 0x08 != 0 {
            AndroidUserKind::Restricted
        } else {
            AndroidUserKind::Unknown
        }
    } else if flags.contains("MANAGED_PROFILE") {
        AndroidUserKind::ManagedProfile
    } else if flags.contains("GUEST") {
        AndroidUserKind::Guest
    } else if flags.contains("RESTRICTED") {
        AndroidUserKind::Restricted
    } else {
        AndroidUserKind::Unknown
    }
}

pub(crate) fn parse_package_list(bytes: &[u8]) -> Result<Vec<PackageListEntry>, DeviceError> {
    let output = std::str::from_utf8(bytes)
        .map_err(|_| DeviceError::new(DeviceErrorCode::MalformedResponse))?;
    let mut packages = Vec::new();
    let mut seen = HashSet::new();
    let mut found_row = false;
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some(row) = line.strip_prefix("package:") else {
            return Err(DeviceError::new(DeviceErrorCode::MalformedResponse));
        };
        found_row = true;
        let mut tokens = row.split_whitespace();
        let package_token = tokens
            .next()
            .ok_or_else(|| DeviceError::new(DeviceErrorCode::MalformedResponse))?;
        let package_id = package_token
            .rsplit_once('=')
            .map_or(package_token, |(_, package_id)| package_id);
        if !valid_package_id(package_id) || !seen.insert(package_id.to_owned()) {
            return Err(DeviceError::new(DeviceErrorCode::MalformedResponse));
        }

        let (mut version_code, mut uid, mut installer_package) = (
            Observation::Unknown,
            Observation::Unknown,
            Observation::Unknown,
        );
        for token in tokens {
            if let Some(value) = token.strip_prefix("versionCode:") {
                version_code = value
                    .parse::<u64>()
                    .map(Observation::Available)
                    .unwrap_or(Observation::Unknown);
            } else if let Some(value) = token.strip_prefix("uid:") {
                uid = parse_uid(value);
            } else if let Some(value) = token.strip_prefix("installer=") {
                installer_package = parse_installer(value);
            }
        }
        packages.push(PackageListEntry {
            package_id: package_id.to_owned(),
            version_code,
            uid,
            installer_package,
        });
        if packages.len() > MAX_PACKAGES {
            return Err(DeviceError::new(DeviceErrorCode::InventoryLimitExceeded));
        }
    }
    if !found_row && !output.trim().is_empty() {
        return Err(DeviceError::new(DeviceErrorCode::MalformedResponse));
    }
    packages.sort_by(|left, right| left.package_id.cmp(&right.package_id));
    Ok(packages)
}

fn parse_uid(value: &str) -> Observation<u32> {
    let mut values = value.split(',');
    let Some(value) = values.next() else {
        return Observation::Unknown;
    };
    if values.next().is_some() {
        return Observation::Unknown;
    }
    value
        .parse::<u32>()
        .map(Observation::Available)
        .unwrap_or(Observation::Unknown)
}

fn parse_installer(value: &str) -> Observation<String> {
    if value == "null" {
        return Observation::Unavailable;
    }
    if valid_package_id(value) && value.len() <= MAX_INSTALLER_ID_BYTES {
        Observation::Available(value.to_owned())
    } else {
        Observation::Unknown
    }
}

pub(crate) fn parse_package_dump(
    bytes: &[u8],
    user_id: AndroidUserId,
) -> Result<HashMap<String, PackageDumpEntry>, DeviceError> {
    let output = std::str::from_utf8(bytes)
        .map_err(|_| DeviceError::new(DeviceErrorCode::MalformedResponse))?;
    let mut entries = HashMap::new();
    let mut current: Option<(String, PackageDumpEntry)> = None;
    let mut in_packages_section = false;
    let mut found_section = false;
    let mut found_header = false;

    for line in output.lines() {
        let trimmed_line = line.trim_end();
        if !line.starts_with(' ')
            && !line.starts_with('\t')
            && let Some(section) = trimmed_line.strip_suffix(':')
        {
            if section == "Packages" {
                in_packages_section = true;
                found_section = true;
            } else if in_packages_section {
                if let Some((id, entry)) = current.take() {
                    insert_dump_entry(&mut entries, id, entry)?;
                }
                in_packages_section = false;
            }
            continue;
        }
        if !in_packages_section {
            continue;
        }

        if let Some(package_id) = package_header(line)? {
            found_header = true;
            if let Some((id, entry)) = current.take() {
                insert_dump_entry(&mut entries, id, entry)?;
            }
            current = Some((
                package_id,
                PackageDumpEntry {
                    version_name: Observation::Unknown,
                    kind: ApplicationKind::Unknown,
                    enabled_state: ApplicationEnabledState::Unknown,
                    first_install_time: Observation::Unknown,
                    last_update_time: Observation::Unknown,
                },
            ));
            continue;
        }

        let Some((_, entry)) = current.as_mut() else {
            continue;
        };
        let trimmed = line.trim_start();
        if let Some(value) = trimmed.strip_prefix("versionName=") {
            entry.version_name = parse_string_field(value, MAX_VERSION_NAME_BYTES);
        } else if let Some(value) = trimmed.strip_prefix("flags=[") {
            let flags = value.split(']').next().unwrap_or_default();
            entry.kind = if flags
                .split_whitespace()
                .any(|flag| flag == "UPDATED_SYSTEM_APP")
            {
                ApplicationKind::UpdatedSystem
            } else if flags.split_whitespace().any(|flag| flag == "SYSTEM") {
                ApplicationKind::System
            } else {
                ApplicationKind::ThirdParty
            };
        } else if let Some(value) = trimmed.strip_prefix("firstInstallTime=") {
            entry.first_install_time = parse_string_field(value, MAX_TIMESTAMP_BYTES);
        } else if let Some(value) = trimmed.strip_prefix("lastUpdateTime=") {
            entry.last_update_time = parse_string_field(value, MAX_TIMESTAMP_BYTES);
        } else if let Some(value) = trimmed.strip_prefix("User ")
            && let Some((raw_user_id, details)) = value.split_once(':')
            && raw_user_id.parse::<u32>().ok() == Some(user_id.raw())
            && let Some(enabled) = parse_enabled_field(details)
        {
            entry.enabled_state = enabled;
        }
    }

    if let Some((id, entry)) = current {
        insert_dump_entry(&mut entries, id, entry)?;
    }
    if !found_section || !found_header {
        return Err(DeviceError::new(DeviceErrorCode::MalformedResponse));
    }
    Ok(entries)
}

fn insert_dump_entry(
    entries: &mut HashMap<String, PackageDumpEntry>,
    id: String,
    entry: PackageDumpEntry,
) -> Result<(), DeviceError> {
    if entries.contains_key(&id) {
        return Err(DeviceError::new(DeviceErrorCode::MalformedResponse));
    }
    if entries.len() >= MAX_PACKAGES {
        return Err(DeviceError::new(DeviceErrorCode::InventoryLimitExceeded));
    }
    entries.insert(id, entry);
    Ok(())
}

fn package_header(line: &str) -> Result<Option<String>, DeviceError> {
    let line = line.trim_start();
    let Some((start, closing)) = line
        .strip_prefix("Package [")
        .map(|rest| (rest, ']'))
        .or_else(|| line.strip_prefix("Package {").map(|rest| (rest, '}')))
        .or_else(|| line.strip_prefix("Package{").map(|rest| (rest, '}')))
    else {
        return Ok(None);
    };
    let Some((package_id, _)) = start.split_once(closing) else {
        return Err(DeviceError::new(DeviceErrorCode::MalformedResponse));
    };
    if !valid_package_id(package_id) {
        return Err(DeviceError::new(DeviceErrorCode::MalformedResponse));
    }
    Ok(Some(package_id.to_owned()))
}

fn parse_string_field(value: &str, max_len: usize) -> Observation<String> {
    let value = value.trim();
    if value == "null" {
        return Observation::Unavailable;
    }
    if value.is_empty() {
        return Observation::Unavailable;
    }
    if value.len() > max_len || value.chars().any(char::is_control) {
        return Observation::Unknown;
    }
    Observation::Available(value.to_owned())
}

fn parse_enabled_field(details: &str) -> Option<ApplicationEnabledState> {
    let enabled = details
        .split_whitespace()
        .find_map(|field| field.strip_prefix("enabled="))?
        .parse::<u8>()
        .ok()?;
    Some(match enabled {
        0 => ApplicationEnabledState::Default,
        1 => ApplicationEnabledState::Enabled,
        2 => ApplicationEnabledState::Disabled,
        3 => ApplicationEnabledState::DisabledByUser,
        4 => ApplicationEnabledState::DisabledUntilUsed,
        _ => ApplicationEnabledState::Unknown,
    })
}

pub(crate) fn parse_launcher_packages(bytes: &[u8]) -> Result<HashSet<String>, DeviceError> {
    let output = std::str::from_utf8(bytes)
        .map_err(|_| DeviceError::new(DeviceErrorCode::MalformedResponse))?;
    let mut packages = HashSet::new();
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() || line == "No activities found" {
            continue;
        }
        let Some(component) = line.split_whitespace().find(|token| token.contains('/')) else {
            return Err(DeviceError::new(DeviceErrorCode::MalformedResponse));
        };
        let Some((package_id, class_name)) = component.split_once('/') else {
            return Err(DeviceError::new(DeviceErrorCode::MalformedResponse));
        };
        if !valid_package_id(package_id) || class_name.is_empty() {
            return Err(DeviceError::new(DeviceErrorCode::MalformedResponse));
        }
        packages.insert(package_id.to_owned());
        if packages.len() > MAX_PACKAGES {
            return Err(DeviceError::new(DeviceErrorCode::InventoryLimitExceeded));
        }
    }
    Ok(packages)
}

pub(crate) fn combine_packages(
    package_rows: Vec<PackageListEntry>,
    details: Option<&HashMap<String, PackageDumpEntry>>,
    launcher_packages: Option<&HashSet<String>>,
) -> (
    Vec<InstalledApplication>,
    InventoryCompleteness,
    Vec<InventoryIssue>,
) {
    let mut issues = vec![InventoryIssue::PackageManagerVisibilityMayBeLimited];
    let missing_details = details.is_none()
        || package_rows
            .iter()
            .any(|row| details.is_some_and(|map| !map.contains_key(&row.package_id)));
    if missing_details {
        issues.push(InventoryIssue::PackageDetailsUnavailable);
    }
    if launcher_packages.is_none() {
        issues.push(InventoryIssue::LauncherQueryUnavailable);
    }

    let applications = package_rows
        .into_iter()
        .map(|row| {
            let metadata = details.and_then(|map| map.get(&row.package_id));
            InstalledApplication {
                package_id: row.package_id.clone(),
                version_name: metadata
                    .map(|entry| entry.version_name.clone())
                    .unwrap_or(Observation::Unknown),
                version_code: row.version_code,
                uid: row.uid,
                kind: metadata
                    .map(|entry| entry.kind)
                    .unwrap_or(ApplicationKind::Unknown),
                enabled_state: metadata
                    .map(|entry| entry.enabled_state)
                    .unwrap_or(ApplicationEnabledState::Unknown),
                installer_package: row.installer_package,
                first_install_time: metadata
                    .map(|entry| entry.first_install_time.clone())
                    .unwrap_or(Observation::Unknown),
                last_update_time: metadata
                    .map(|entry| entry.last_update_time.clone())
                    .unwrap_or(Observation::Unknown),
                launcher_visibility: match launcher_packages {
                    Some(packages) if packages.contains(&row.package_id) => {
                        LauncherVisibility::Visible
                    }
                    Some(_) => LauncherVisibility::NotVisible,
                    None => LauncherVisibility::Unknown,
                },
            }
        })
        .collect();
    let completeness = if !missing_details && launcher_packages.is_some() {
        InventoryCompleteness::Complete
    } else {
        InventoryCompleteness::Partial
    };
    (applications, completeness, issues)
}

pub(crate) fn valid_package_id(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_PACKAGE_ID_BYTES {
        return false;
    }
    let mut segments = value.split('.');
    segments.all(|segment| {
        let mut bytes = segment.bytes();
        matches!(bytes.next(), Some(first) if first.is_ascii_alphabetic() || first == b'_')
            && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    })
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_PACKAGES, combine_packages, parse_launcher_packages, parse_package_dump,
        parse_package_list, parse_users,
    };
    use sairtrace_core::{
        application::{
            AndroidUserId, AndroidUserKind, ApplicationEnabledState, ApplicationKind,
            InventoryCompleteness, InventoryIssue, LauncherVisibility, Observation,
        },
        device::DeviceErrorCode,
    };

    #[test]
    fn parses_profiles_without_retaining_user_display_names() {
        let users = parse_users(
            b"Users:\n  UserInfo{0:Owner account:13} running\n  UserInfo{10:Work profile:32} running\n",
        )
        .expect("valid Android user listing");
        assert_eq!(users.len(), 2);
        assert_eq!(users[0].kind, AndroidUserKind::Primary);
        assert_eq!(users[1].id.raw(), 10);
        assert_eq!(users[1].kind, AndroidUserKind::ManagedProfile);
        assert!(!format!("{users:?}").contains("Owner account"));
    }

    #[test]
    fn parses_sanitized_galaxy_a71_android_13_user_response() {
        let users = parse_users(b"Users:\n\tUserInfo{0:Owner:c13} running\n")
            .expect("ADB pm list users response");
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].id, AndroidUserId::from_raw(0));
        assert_eq!(users[0].kind, AndroidUserKind::Primary);
        assert!(!format!("{users:?}").contains("Owner"));
    }

    #[test]
    fn rejects_malformed_and_duplicate_user_responses() {
        assert_eq!(
            parse_users(b"Users:\n UserInfo{bad:Owner:1}\n")
                .expect_err("bad user ID")
                .code,
            DeviceErrorCode::MalformedResponse
        );
        assert_eq!(
            parse_users(b"Users:\n UserInfo{0:Owner:1}\n UserInfo{0:Other:1}\n")
                .expect_err("duplicate profile")
                .code,
            DeviceErrorCode::MalformedResponse
        );
    }

    #[test]
    fn parses_batched_package_rows_and_preserves_unknown_installer_values() {
        let packages = parse_package_list(
            b"package:com.example.tool versionCode:42 installer=com.android.vending uid:10123\npackage:android versionCode:35 installer=null uid:1000\n",
        )
        .expect("valid package rows");
        assert_eq!(packages.len(), 2);
        let tool = packages
            .iter()
            .find(|package| package.package_id == "com.example.tool")
            .expect("tool package");
        assert_eq!(tool.version_code, Observation::Available(42));
        assert_eq!(tool.uid, Observation::Available(10123));
        assert_eq!(
            tool.installer_package,
            Observation::Available("com.android.vending".into())
        );
        let android = packages
            .iter()
            .find(|package| package.package_id == "android")
            .expect("android package");
        assert_eq!(android.installer_package, Observation::Unavailable);
    }

    #[test]
    fn preserves_mixed_case_oem_package_ids_across_inventory_parsers() {
        let package_id = "com.huawei.localBackup";
        let rows = parse_package_list(
            b"package:com.huawei.localBackup versionCode:1 uid:10001\npackage:com.huawei.android.FloatTasks versionCode:2 uid:10002\n",
        )
        .expect("valid mixed-case Android package IDs");
        assert_eq!(rows[0].package_id, "com.huawei.android.FloatTasks");
        assert_eq!(rows[1].package_id, package_id);

        let dump = parse_package_dump(
            b"Packages:\n  Package [com.huawei.localBackup] (abc):\n    versionName=1.0\n    flags=[ HAS_CODE ]\n    User 0: installed=true enabled=1\n",
            AndroidUserId::from_raw(0),
        )
        .expect("valid OEM package dump");
        assert!(dump.contains_key(package_id));

        let launchers = parse_launcher_packages(b"com.huawei.localBackup/.MainActivity\n")
            .expect("valid OEM launcher component");
        assert!(launchers.contains(package_id));
    }

    #[test]
    fn malformed_package_output_is_not_reported_as_an_empty_inventory() {
        assert_eq!(
            parse_package_list(b"ADB failed to list packages\n")
                .expect_err("unexpected response")
                .code,
            DeviceErrorCode::MalformedResponse
        );
        assert_eq!(
            parse_package_list(b"package:../bad versionCode:1 uid:1\n")
                .expect_err("unsafe package identifier")
                .code,
            DeviceErrorCode::MalformedResponse
        );
    }

    #[test]
    fn parses_updated_system_enabled_states_and_device_reported_times() {
        let dump = b"Packages:\n  Package [com.example.updated] (abc):\n    versionName=2.4.1\n    flags=[ SYSTEM UPDATED_SYSTEM_APP HAS_CODE ]\n    firstInstallTime=2023-01-01 10:20:30\n    lastUpdateTime=2024-02-03 11:12:13\n    User 0: ceDataInode=1 installed=true enabled=3\n  Package [com.example.user] (def):\n    versionName=null\n    flags=[ HAS_CODE ]\n    User 0: installed=true enabled=1\n    User 10: installed=true enabled=2\n";
        let entries = parse_package_dump(dump, AndroidUserId::from_raw(0))
            .expect("valid Android package dump");
        let updated = entries.get("com.example.updated").expect("updated package");
        assert_eq!(updated.kind, ApplicationKind::UpdatedSystem);
        assert_eq!(
            updated.enabled_state,
            ApplicationEnabledState::DisabledByUser
        );
        assert_eq!(updated.version_name, Observation::Available("2.4.1".into()));
        assert_eq!(
            updated.first_install_time,
            Observation::Available("2023-01-01 10:20:30".into())
        );
        assert_eq!(
            entries["com.example.user"].enabled_state,
            ApplicationEnabledState::Enabled
        );

        let work_profile = parse_package_dump(dump, AndroidUserId::from_raw(10))
            .expect("profile-specific enabled states");
        assert_eq!(
            work_profile["com.example.user"].enabled_state,
            ApplicationEnabledState::Disabled
        );
    }

    #[test]
    fn package_dump_accepts_bracket_and_brace_package_headers() {
        let dump = b"Packages:\n  Package {com.example.braced} (abc):\n    versionName=1.0\n    flags=[ HAS_CODE ]\n    User 0: installed=true enabled=1\n  Package{com.example.compact} (def):\n    flags=[ SYSTEM ]\n    User 0: installed=true enabled=1\n";
        let entries = parse_package_dump(dump, AndroidUserId::from_raw(0))
            .expect("Android and OEM package header delimiters");
        assert_eq!(entries.len(), 2);
        assert_eq!(
            entries["com.example.braced"].kind,
            ApplicationKind::ThirdParty
        );
        assert_eq!(entries["com.example.compact"].kind, ApplicationKind::System);
    }

    #[test]
    fn ignores_factory_package_blocks_outside_the_active_packages_section() {
        let dump = b"Hidden system packages:\n  Package [com.example.updated] (factory):\n    versionName=1.0\n    flags=[ SYSTEM HAS_CODE ]\nPackages:\n  Package [com.example.updated] (active):\n    versionName=2.0\n    flags=[ SYSTEM UPDATED_SYSTEM_APP HAS_CODE ]\n    User 0: installed=true enabled=1\nShared users:\n";
        let entries = parse_package_dump(dump, AndroidUserId::from_raw(0))
            .expect("active package entry should be parsed");
        assert_eq!(entries.len(), 1);
        let app = entries.get("com.example.updated").expect("active package");
        assert_eq!(app.version_name, Observation::Available("2.0".into()));
        assert_eq!(app.kind, ApplicationKind::UpdatedSystem);
    }

    #[test]
    fn rejects_package_dumps_over_the_inventory_limit_while_parsing() {
        let mut dump = String::from("Packages:\n");
        for index in 0..=MAX_PACKAGES {
            dump.push_str(&format!("  Package [com.example.p{index}] (hash):\n"));
        }
        assert_eq!(
            parse_package_dump(dump.as_bytes(), AndroidUserId::from_raw(0))
                .expect_err("package cap is enforced during parsing")
                .code,
            DeviceErrorCode::InventoryLimitExceeded
        );
    }

    #[test]
    fn malformed_dump_and_launcher_responses_fail_closed() {
        assert_eq!(
            parse_package_dump(b"garbled", AndroidUserId::from_raw(0))
                .expect_err("dump must have package headers")
                .code,
            DeviceErrorCode::MalformedResponse
        );
        assert_eq!(
            parse_launcher_packages(b"not a component")
                .expect_err("unknown output cannot mean no launcher")
                .code,
            DeviceErrorCode::MalformedResponse
        );
    }

    #[test]
    fn launcher_query_results_are_separate_from_package_malware_classification() {
        let launchers = parse_launcher_packages(
            b"com.example.launcher/.MainActivity\ncom.android.settings/.Settings\n",
        )
        .expect("valid package manager activity components");
        let rows = parse_package_list(
            b"package:com.example.launcher versionCode:1 installer=null uid:10001\npackage:com.example.hidden versionCode:1 installer=null uid:10002\n",
        )
        .expect("valid package rows");
        let (applications, completeness, issues) = combine_packages(rows, None, Some(&launchers));
        assert_eq!(completeness, InventoryCompleteness::Partial);
        assert!(issues.contains(&InventoryIssue::PackageDetailsUnavailable));
        assert_eq!(
            applications
                .iter()
                .find(|app| app.package_id == "com.example.launcher")
                .expect("launcher app")
                .launcher_visibility,
            LauncherVisibility::Visible
        );
        let hidden = applications
            .iter()
            .find(|app| app.package_id == "com.example.hidden")
            .expect("non-launcher app");
        assert_eq!(hidden.launcher_visibility, LauncherVisibility::NotVisible);
        assert_eq!(hidden.kind, ApplicationKind::Unknown);
        assert!(issues.contains(&InventoryIssue::PackageManagerVisibilityMayBeLimited));
    }

    #[test]
    fn missing_dump_records_make_the_inventory_partial() {
        let rows = parse_package_list(
            b"package:com.example.present versionCode:1 installer=null uid:10001\npackage:com.example.missing versionCode:1 installer=null uid:10002\n",
        )
        .expect("valid package list");
        let details = parse_package_dump(
            b"Packages:\n  Package [com.example.present] (hash):\n    versionName=1.0\n",
            AndroidUserId::from_raw(0),
        )
        .expect("valid partial details");
        let launchers = parse_launcher_packages(b"No activities found\n")
            .expect("valid empty launcher response");
        let (apps, completeness, issues) = combine_packages(rows, Some(&details), Some(&launchers));

        assert_eq!(completeness, InventoryCompleteness::Partial);
        assert!(issues.contains(&InventoryIssue::PackageDetailsUnavailable));
        let missing = apps
            .iter()
            .find(|app| app.package_id == "com.example.missing")
            .expect("missing metadata row remains visible");
        assert_eq!(missing.kind, ApplicationKind::Unknown);
    }
}
