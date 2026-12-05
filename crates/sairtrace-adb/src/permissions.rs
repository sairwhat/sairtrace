use std::collections::{HashMap, HashSet};

use sairtrace_core::{
    application::AndroidUserId,
    device::{DeviceError, DeviceErrorCode},
    permission::{
        AppOpsMode, ApplicationAppOp, ApplicationPermission, PermissionEvidence,
        PermissionEvidenceScope, PermissionEvidenceSource, PermissionGrantState,
        PermissionRequestState,
    },
};

const MAX_PERMISSION_ROWS: usize = 512;
const MAX_APP_OP_ROWS: usize = 256;
const MAX_COMPONENTS: usize = 512;
const MAX_DEVICE_IDLE_PACKAGES: usize = 4096;

#[derive(Debug)]
pub(crate) struct ParsedAppOps {
    pub operations: Vec<ApplicationAppOp>,
    pub malformed_rows: usize,
    pub ambiguous_rows: usize,
}

#[derive(Debug)]
pub(crate) struct AppOpsParseError {
    pub code: DeviceErrorCode,
    pub malformed_rows: usize,
}

#[derive(Debug)]
pub(crate) struct ParsedPackagePermissions {
    pub permissions: Vec<ApplicationPermission>,
    pub accessibility_components: Vec<String>,
    pub notification_listener_components: Vec<String>,
    pub device_admin_components: Vec<String>,
    pub vpn_components: Vec<String>,
    pub runtime_permissions_observed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PermissionSection {
    Requested,
    Install,
    Runtime,
}

pub(crate) fn parse_package_permissions(
    bytes: &[u8],
    package_id: &str,
    user_id: AndroidUserId,
) -> Result<ParsedPackagePermissions, DeviceError> {
    let output = std::str::from_utf8(bytes)
        .map_err(|_| DeviceError::new(DeviceErrorCode::MalformedResponse))?;
    let mut in_package = false;
    let mut package_seen = false;
    let mut section: Option<(PermissionSection, usize, Option<u32>)> = None;
    let mut current_user = None;
    let mut requested_seen = false;
    let mut runtime_permissions_observed = false;
    let mut requested = HashSet::<String>::new();
    let mut install_grants = HashMap::<String, Option<bool>>::new();
    let mut runtime_grants = HashMap::<String, Option<bool>>::new();
    let mut accessibility_components = Vec::new();
    let mut notification_listener_components = Vec::new();
    let mut device_admin_components = Vec::new();
    let mut vpn_components = Vec::new();
    let mut resolver_table = None;
    let mut resolver_action: Option<String> = None;

    for line in output.lines() {
        let trimmed = line.trim();
        let indent = line.len().saturating_sub(line.trim_start().len());

        if let Some(name) = package_header(trimmed) {
            if in_package {
                break;
            }
            if name == package_id {
                in_package = true;
                package_seen = true;
            }
            continue;
        }
        if !in_package {
            continue;
        }

        if trimmed.eq_ignore_ascii_case("Service Resolver Table:") {
            resolver_table = Some("service");
            resolver_action = None;
        } else if trimmed.eq_ignore_ascii_case("Receiver Resolver Table:") {
            resolver_table = Some("receiver");
            resolver_action = None;
        } else if trimmed.ends_with(':') {
            let action = trimmed.trim_end_matches(':').trim_matches('"');
            resolver_action = match (resolver_table, action) {
                (Some("service"), "android.accessibilityservice.AccessibilityService") => {
                    Some("accessibility".to_owned())
                }
                (Some("service"), "android.service.notification.NotificationListenerService") => {
                    Some("notification".to_owned())
                }
                (Some("service"), "android.net.VpnService") => Some("vpn".to_owned()),
                (Some("receiver"), "android.app.action.DEVICE_ADMIN_ENABLED") => {
                    Some("admin".to_owned())
                }
                _ if indent <= 4 => None,
                _ => resolver_action.clone(),
            };
        } else if let Some(role) = resolver_action.as_deref()
            && let Some(component) = component_for_package(trimmed, package_id)
        {
            let destination = match role {
                "accessibility" => Some(&mut accessibility_components),
                "notification" => Some(&mut notification_listener_components),
                "admin" => Some(&mut device_admin_components),
                "vpn" => Some(&mut vpn_components),
                _ => None,
            };
            if let Some(destination) = destination {
                if destination.len() >= MAX_COMPONENTS {
                    return Err(DeviceError::new(DeviceErrorCode::OutputLimitExceeded));
                }
                if !destination.contains(&component) {
                    destination.push(component);
                }
            }
        }

        if let Some((active_section, base_indent, active_user)) = section
            && indent <= base_indent
        {
            section = None;
            if active_section == PermissionSection::Runtime && active_user == Some(user_id.raw()) {
                runtime_permissions_observed = true;
            }
        }

        if trimmed.eq_ignore_ascii_case("requested permissions:") {
            requested_seen = true;
            section = Some((PermissionSection::Requested, indent, None));
            continue;
        }
        if trimmed.eq_ignore_ascii_case("install permissions:") {
            section = Some((PermissionSection::Install, indent, None));
            continue;
        }
        if let Some(parsed_user) = parse_user_header(trimmed) {
            current_user = Some(parsed_user);
            section = None;
            continue;
        }
        if trimmed.eq_ignore_ascii_case("runtime permissions:") {
            section = Some((PermissionSection::Runtime, indent, current_user));
            if current_user == Some(user_id.raw()) {
                runtime_permissions_observed = true;
            }
            continue;
        }

        let Some((active_section, _, active_user)) = section else {
            continue;
        };
        match active_section {
            PermissionSection::Requested => {
                if valid_permission_id(trimmed) {
                    requested.insert(trimmed.to_owned());
                    if requested.len() > MAX_PERMISSION_ROWS {
                        return Err(DeviceError::new(DeviceErrorCode::OutputLimitExceeded));
                    }
                }
            }
            PermissionSection::Install => {
                if let Some((permission, granted)) = parse_grant(trimmed) {
                    insert_grant(&mut install_grants, permission, granted);
                }
            }
            PermissionSection::Runtime if active_user == Some(user_id.raw()) => {
                if let Some((permission, granted)) = parse_grant(trimmed) {
                    insert_grant(&mut runtime_grants, permission, granted);
                }
            }
            PermissionSection::Runtime => {}
        }
    }

    if let Some((PermissionSection::Runtime, _, Some(active_user))) = section
        && active_user == user_id.raw()
    {
        runtime_permissions_observed = true;
    }
    if !package_seen || !requested_seen {
        return Err(DeviceError::new(DeviceErrorCode::UnsupportedResponseFormat));
    }

    accessibility_components.sort();
    notification_listener_components.sort();
    device_admin_components.sort();
    vpn_components.sort();

    let mut identifiers = requested.clone();
    identifiers.extend([
        "android.permission.SYSTEM_ALERT_WINDOW".to_owned(),
        "android.permission.PACKAGE_USAGE_STATS".to_owned(),
        "android.permission.REQUEST_INSTALL_PACKAGES".to_owned(),
    ]);
    if identifiers.len() > MAX_PERMISSION_ROWS {
        return Err(DeviceError::new(DeviceErrorCode::OutputLimitExceeded));
    }

    let mut permissions = identifiers
        .into_iter()
        .map(|identifier| {
            let requested_state = if requested.contains(&identifier) {
                PermissionRequestState::Requested
            } else {
                PermissionRequestState::NotRequested
            };
            let mut evidence = vec![PermissionEvidence {
                source: PermissionEvidenceSource::PackageManagerRequestedPermissions,
                scope: PermissionEvidenceScope::Package,
            }];
            let grant = if let Some(value) = runtime_grants.get(&identifier) {
                evidence.push(PermissionEvidence {
                    source: PermissionEvidenceSource::PackageManagerRuntimePermissions,
                    scope: PermissionEvidenceScope::SelectedProfile,
                });
                value.map_or(PermissionGrantState::Unknown, |granted| {
                    if granted {
                        PermissionGrantState::Granted
                    } else {
                        PermissionGrantState::Denied
                    }
                })
            } else if let Some(value) = install_grants.get(&identifier) {
                evidence.push(PermissionEvidence {
                    source: PermissionEvidenceSource::PackageManagerInstallPermissions,
                    scope: PermissionEvidenceScope::Package,
                });
                value.map_or(PermissionGrantState::Unknown, |granted| {
                    if granted {
                        PermissionGrantState::Granted
                    } else {
                        PermissionGrantState::Denied
                    }
                })
            } else if requested_state == PermissionRequestState::NotRequested {
                PermissionGrantState::NotApplicable
            } else {
                PermissionGrantState::Unknown
            };
            ApplicationPermission {
                identifier,
                request_state: requested_state,
                grant_state: grant,
                evidence,
            }
        })
        .collect::<Vec<_>>();
    permissions.sort_by(|left, right| left.identifier.cmp(&right.identifier));

    Ok(ParsedPackagePermissions {
        permissions,
        accessibility_components,
        notification_listener_components,
        device_admin_components,
        vpn_components,
        runtime_permissions_observed,
    })
}

fn package_header(line: &str) -> Option<&str> {
    let (rest, closing) = line
        .strip_prefix("Package [")
        .map(|rest| (rest, ']'))
        .or_else(|| line.strip_prefix("Package {").map(|rest| (rest, '}')))
        .or_else(|| line.strip_prefix("Package{").map(|rest| (rest, '}')))?;
    let end = rest.find(closing)?;
    Some(&rest[..end])
}

fn parse_user_header(line: &str) -> Option<u32> {
    let rest = line.strip_prefix("User ")?;
    let id = rest.split([':', ' ']).next()?;
    id.parse().ok()
}

fn valid_permission_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'$'))
        && value.contains('.')
}

fn parse_grant(line: &str) -> Option<(String, Option<bool>)> {
    let (identifier, value) = line.split_once(':')?;
    let identifier = identifier.trim();
    if !valid_permission_id(identifier) {
        return None;
    }
    let value = value.trim_start();
    let granted = if value.starts_with("granted=true") {
        Some(true)
    } else if value.starts_with("granted=false") {
        Some(false)
    } else {
        return None;
    };
    Some((identifier.to_owned(), granted))
}

fn insert_grant(
    grants: &mut HashMap<String, Option<bool>>,
    identifier: String,
    granted: Option<bool>,
) {
    match grants.entry(identifier) {
        std::collections::hash_map::Entry::Vacant(entry) => {
            entry.insert(granted);
        }
        std::collections::hash_map::Entry::Occupied(mut entry) => {
            if *entry.get() != granted {
                entry.insert(None);
            }
        }
    }
}

fn component_for_package(line: &str, package_id: &str) -> Option<String> {
    let prefix = format!("{package_id}/");
    let candidate = line
        .split_whitespace()
        .find(|word| word.starts_with(&prefix))?;
    let class_name = candidate.strip_prefix(&prefix)?;
    if class_name.is_empty()
        || class_name.len() > 256
        || !class_name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'$'))
    {
        return None;
    }
    Some(candidate.to_owned())
}

pub(crate) fn parse_app_ops(bytes: &[u8]) -> Result<ParsedAppOps, AppOpsParseError> {
    let output = std::str::from_utf8(bytes).map_err(|_| AppOpsParseError {
        code: DeviceErrorCode::MalformedResponse,
        malformed_rows: 0,
    })?;
    let mut scope = PermissionEvidenceScope::ApplicationUid;
    let mut operations = HashMap::<(String, PermissionEvidenceScope), ApplicationAppOp>::new();
    let mut malformed_rows = 0usize;
    let mut ambiguous_rows = 0usize;
    for line in output.lines() {
        let mut value = line.trim();
        if value.is_empty() || value == "No operations." || value == "No operations" {
            continue;
        }
        if let Some(rest) = value.strip_prefix("Uid mode:") {
            scope = PermissionEvidenceScope::ApplicationUid;
            value = rest.trim();
            if value.is_empty() {
                continue;
            }
        } else if let Some(rest) = value.strip_prefix("Package mode:") {
            scope = PermissionEvidenceScope::Package;
            value = rest.trim();
            if value.is_empty() {
                continue;
            }
        }

        let Some((raw_identifier, details)) = value.rsplit_once(": ") else {
            malformed_rows += 1;
            continue;
        };
        let Some(identifier) = canonical_app_op_identifier(raw_identifier) else {
            malformed_rows += 1;
            continue;
        };
        let mode_text = details.split(';').next().unwrap_or_default().trim();
        let mode = match mode_text.to_ascii_lowercase().as_str() {
            "allow" | "allowed" => AppOpsMode::Allowed,
            "ignore" | "ignored" => AppOpsMode::Ignored,
            "deny" | "errored" | "error" => AppOpsMode::Errored,
            "default" => AppOpsMode::Default,
            "foreground" => AppOpsMode::Foreground,
            "ask" => AppOpsMode::Ask,
            _ => AppOpsMode::Unknown,
        };
        let evidence = PermissionEvidence {
            source: PermissionEvidenceSource::AppOpsShell,
            scope,
        };
        let operation = ApplicationAppOp {
            identifier: identifier.clone(),
            mode,
            scope,
            evidence,
        };
        match operations.entry((identifier, scope)) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(operation);
            }
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                if entry.get().mode != mode && entry.get().mode != AppOpsMode::Unknown {
                    entry.get_mut().mode = AppOpsMode::Unknown;
                    ambiguous_rows += 1;
                }
            }
        }
        if operations.len() > MAX_APP_OP_ROWS {
            return Err(AppOpsParseError {
                code: DeviceErrorCode::OutputLimitExceeded,
                malformed_rows: 0,
            });
        }
    }
    if operations.is_empty() && malformed_rows > 0 {
        return Err(AppOpsParseError {
            code: DeviceErrorCode::MalformedResponse,
            malformed_rows,
        });
    }
    let mut operations = operations.into_values().collect::<Vec<_>>();
    operations.sort_by(|left, right| {
        left.identifier
            .cmp(&right.identifier)
            .then_with(|| app_op_scope_order(left.scope).cmp(&app_op_scope_order(right.scope)))
    });
    Ok(ParsedAppOps {
        operations,
        malformed_rows,
        ambiguous_rows,
    })
}

const fn app_op_scope_order(scope: PermissionEvidenceScope) -> u8 {
    match scope {
        PermissionEvidenceScope::Package => 0,
        PermissionEvidenceScope::ApplicationUid => 1,
        PermissionEvidenceScope::SelectedProfile => 2,
        PermissionEvidenceScope::DeviceWide => 3,
    }
}

fn canonical_app_op_identifier(value: &str) -> Option<String> {
    let value = value.trim();
    let identifier = value
        .strip_prefix("android:")
        .map(str::to_owned)
        .unwrap_or_else(|| value.to_ascii_lowercase());
    if identifier.is_empty()
        || identifier.len() > 128
        || !identifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b':'))
    {
        return None;
    }
    Some(identifier)
}

pub(crate) fn app_op_mode<'a>(
    operations: &'a [ApplicationAppOp],
    expected: &str,
) -> Option<&'a ApplicationAppOp> {
    operations
        .iter()
        .filter(|operation| {
            let identifier = operation
                .identifier
                .strip_prefix("android:")
                .unwrap_or(&operation.identifier);
            identifier.eq_ignore_ascii_case(expected)
        })
        .min_by_key(|operation| app_op_scope_order(operation.scope))
}

pub(crate) fn parse_enabled_components(bytes: &[u8]) -> Result<Vec<String>, DeviceError> {
    let output = std::str::from_utf8(bytes)
        .map_err(|_| DeviceError::new(DeviceErrorCode::MalformedResponse))?
        .trim();
    if output == "null" || output.is_empty() {
        return Ok(Vec::new());
    }
    let mut components = Vec::new();
    for component in output.split(':') {
        if !valid_flattened_component(component) {
            return Err(DeviceError::new(DeviceErrorCode::MalformedResponse));
        }
        components.push(component.to_owned());
        if components.len() > MAX_COMPONENTS {
            return Err(DeviceError::new(DeviceErrorCode::OutputLimitExceeded));
        }
    }
    components.sort();
    components.dedup();
    Ok(components)
}

pub(crate) fn parse_always_on_vpn_package(bytes: &[u8]) -> Result<Option<String>, DeviceError> {
    let value = std::str::from_utf8(bytes)
        .map_err(|_| DeviceError::new(DeviceErrorCode::MalformedResponse))?
        .trim();
    if value == "null" {
        return Ok(None);
    }
    if valid_package_id(value) {
        Ok(Some(value.to_owned()))
    } else {
        Err(DeviceError::new(DeviceErrorCode::MalformedResponse))
    }
}

pub(crate) fn parse_device_admin_components(
    bytes: &[u8],
    user_id: AndroidUserId,
) -> Result<Vec<String>, DeviceError> {
    let output = std::str::from_utf8(bytes)
        .map_err(|_| DeviceError::new(DeviceErrorCode::MalformedResponse))?;
    let header = format!("Enabled Device Admins (User {},", user_id.raw());
    let mut in_user = false;
    let mut saw_user = false;
    let mut components = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        let indent = line.len().saturating_sub(line.trim_start().len());
        if trimmed.starts_with("Enabled Device Admins (User ") {
            in_user = trimmed.starts_with(&header);
            saw_user |= in_user;
            continue;
        }
        if !in_user {
            continue;
        }
        if !trimmed.is_empty() && indent <= 2 {
            in_user = false;
            continue;
        }
        if !trimmed.ends_with(':') {
            continue;
        }
        let candidate = trimmed.trim_end_matches(':');
        if let Some((package_id, class_name)) = candidate.split_once('/')
            && valid_package_id(package_id)
            && valid_component_class(class_name)
        {
            if components.len() >= MAX_COMPONENTS {
                return Err(DeviceError::new(DeviceErrorCode::OutputLimitExceeded));
            }
            components.push(candidate.to_owned());
        }
    }
    if !saw_user {
        return Err(DeviceError::new(DeviceErrorCode::UnsupportedResponseFormat));
    }
    components.sort();
    components.dedup();
    Ok(components)
}

pub(crate) fn parse_device_idle_exemptions(bytes: &[u8]) -> Result<Vec<String>, DeviceError> {
    let output = std::str::from_utf8(bytes)
        .map_err(|_| DeviceError::new(DeviceErrorCode::MalformedResponse))?;
    let mut section = None;
    let mut saw_user_apps = false;
    let mut saw_system_apps = false;
    let mut packages = HashSet::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(heading) = trimmed.strip_suffix(':')
            && heading.starts_with("Whitelist ")
        {
            section = match heading {
                "Whitelist user apps" => {
                    saw_user_apps = true;
                    Some("package")
                }
                "Whitelist system apps" | "Whitelist (except idle) system apps" => {
                    saw_system_apps = true;
                    Some("package")
                }
                _ => None,
            };
            continue;
        }
        if section == Some("package") && valid_package_id(trimmed) {
            packages.insert(trimmed.to_owned());
            if packages.len() > MAX_DEVICE_IDLE_PACKAGES {
                return Err(DeviceError::new(DeviceErrorCode::OutputLimitExceeded));
            }
        }
    }
    if !saw_user_apps || !saw_system_apps {
        return Err(DeviceError::new(DeviceErrorCode::UnsupportedResponseFormat));
    }
    let mut packages = packages.into_iter().collect::<Vec<_>>();
    packages.sort();
    Ok(packages)
}

fn valid_flattened_component(value: &str) -> bool {
    let Some((package_id, class_name)) = value.split_once('/') else {
        return false;
    };
    valid_package_id(package_id) && valid_component_class(class_name)
}

fn valid_component_class(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'$'))
}

fn valid_package_id(value: &str) -> bool {
    if value.len() > 255 || value.is_empty() {
        return false;
    }
    let mut segments = value.split('.');
    segments.all(|segment| {
        !segment.is_empty()
            && segment.as_bytes()[0].is_ascii_alphabetic()
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    })
}

#[cfg(test)]
mod tests {
    use sairtrace_core::{
        application::AndroidUserId,
        device::DeviceErrorCode,
        permission::{
            AppOpsMode, PermissionEvidenceScope, PermissionGrantState, PermissionRequestState,
        },
    };

    use super::{
        app_op_mode, parse_always_on_vpn_package, parse_app_ops, parse_device_admin_components,
        parse_device_idle_exemptions, parse_enabled_components, parse_package_permissions,
    };

    const ONEUI_ANDROID_13_APPOPS: &str =
        include_str!("../tests/fixtures/oneui-android13-appops-duplicates.txt");

    const PACKAGE_DUMP: &str = r#"Package [com.example.app] (abcd):
  requested permissions:
    android.permission.READ_CONTACTS
    android.permission.SYSTEM_ALERT_WINDOW
    android.permission.REQUEST_INSTALL_PACKAGES
  install permissions:
    android.permission.READ_CONTACTS: granted=true
  User 0: installed=true
    runtime permissions:
      android.permission.READ_CONTACTS: granted=false, flags=[ USER_SET ]
      android.permission.CAMERA: granted=true, flags=[ USER_SET ]
  Service Resolver Table:
    Non-Data Actions:
      android.accessibilityservice.AccessibilityService:
        1234 com.example.app/.ReaderService filter 5678 permission android.permission.BIND_ACCESSIBILITY_SERVICE
  Receiver Resolver Table:
    Non-Data Actions:
      android.app.action.DEVICE_ADMIN_ENABLED:
        1234 com.example.app/.AdminReceiver filter 5678
"#;

    #[test]
    fn parses_requested_and_explicit_per_profile_grant_states_without_inference() {
        let parsed = parse_package_permissions(
            PACKAGE_DUMP.as_bytes(),
            "com.example.app",
            AndroidUserId::from_raw(0),
        )
        .expect("valid package dump");
        let read_contacts = parsed
            .permissions
            .iter()
            .find(|permission| permission.identifier == "android.permission.READ_CONTACTS")
            .expect("requested permission");
        assert_eq!(
            read_contacts.request_state,
            PermissionRequestState::Requested
        );
        assert_eq!(read_contacts.grant_state, PermissionGrantState::Denied);
        let overlay = parsed
            .permissions
            .iter()
            .find(|permission| permission.identifier == "android.permission.SYSTEM_ALERT_WINDOW")
            .expect("overlay permission");
        assert_eq!(overlay.grant_state, PermissionGrantState::Unknown);
        assert_eq!(parsed.accessibility_components.len(), 1);
        assert_eq!(parsed.device_admin_components.len(), 1);

        let other_profile = parse_package_permissions(
            PACKAGE_DUMP.as_bytes(),
            "com.example.app",
            AndroidUserId::from_raw(10),
        )
        .expect("package remains parseable for another profile");
        let contacts = other_profile
            .permissions
            .iter()
            .find(|permission| permission.identifier == "android.permission.READ_CONTACTS")
            .expect("requested permission");
        assert_eq!(contacts.grant_state, PermissionGrantState::Granted);
        assert!(!other_profile.runtime_permissions_observed);
    }

    #[test]
    fn missing_requested_permission_section_is_unsupported_not_denied() {
        let result = parse_package_permissions(
            b"Package [com.example.app] (abcd):\n  User 0:\n",
            "com.example.app",
            AndroidUserId::from_raw(0),
        );
        assert_eq!(
            result
                .expect_err("unrecognized response shape stays unsupported")
                .code,
            DeviceErrorCode::UnsupportedResponseFormat
        );
    }

    #[test]
    fn package_dump_parser_accepts_android_and_oem_delimiters_and_heading_case() {
        let parsed = parse_package_permissions(
            b"Package {com.example.app} (abcd):\n  Requested Permissions:\n    android.permission.INTERNET\n  User 0:\n    Runtime Permissions:\n",
            "com.example.app",
            AndroidUserId::from_raw(0),
        )
        .expect("supported brace header and heading case");
        assert!(parsed.runtime_permissions_observed);
        assert!(parsed.permissions.iter().any(|permission| {
            permission.identifier == "android.permission.INTERNET"
                && permission.request_state == PermissionRequestState::Requested
        }));
    }

    #[test]
    fn appops_default_and_foreground_modes_remain_distinct() {
        let output = b"Uid mode: SYSTEM_ALERT_WINDOW: default; rejectTime=+1s\nGET_USAGE_STATS: foreground; time=+2s\n";
        let parsed = parse_app_ops(output).expect("valid appops output");
        assert_eq!(
            app_op_mode(&parsed.operations, "SYSTEM_ALERT_WINDOW").map(|entry| entry.mode),
            Some(AppOpsMode::Default)
        );
        assert_eq!(
            app_op_mode(&parsed.operations, "GET_USAGE_STATS").map(|entry| entry.mode),
            Some(AppOpsMode::Foreground)
        );
        assert_eq!(
            parsed.operations[0].scope,
            PermissionEvidenceScope::ApplicationUid
        );
        assert_eq!(parsed.malformed_rows, 0);
        assert_eq!(parsed.ambiguous_rows, 0);
    }

    #[test]
    fn sanitized_oneui_android_13_duplicates_preserve_good_rows_and_mark_conflicts_unknown() {
        let parsed = parse_app_ops(ONEUI_ANDROID_13_APPOPS.as_bytes())
            .expect("legitimate duplicate mode rows remain partially usable");
        assert_eq!(parsed.malformed_rows, 0);
        assert_eq!(parsed.ambiguous_rows, 3);
        assert_eq!(parsed.operations.len(), 4);
        assert_eq!(
            app_op_mode(&parsed.operations, "CAMERA").map(|entry| entry.mode),
            Some(AppOpsMode::Unknown)
        );
        assert_eq!(
            app_op_mode(&parsed.operations, "READ_CONTACTS").map(|entry| entry.mode),
            Some(AppOpsMode::Ignored)
        );
    }

    #[test]
    fn appops_rows_with_explicit_package_and_uid_scopes_remain_separate() {
        let parsed = parse_app_ops(
            b"Uid mode: SYSTEM_ALERT_WINDOW: allow\nPackage mode: SYSTEM_ALERT_WINDOW: ignore\n",
        )
        .expect("different AppOps scopes are separate observations");
        assert_eq!(parsed.operations.len(), 2);
        assert_eq!(
            app_op_mode(&parsed.operations, "SYSTEM_ALERT_WINDOW").map(|entry| entry.mode),
            Some(AppOpsMode::Ignored)
        );
        assert_eq!(
            app_op_mode(&parsed.operations, "SYSTEM_ALERT_WINDOW").map(|entry| entry.scope),
            Some(PermissionEvidenceScope::Package)
        );
    }

    #[test]
    fn malformed_appops_rows_are_counted_without_discarding_valid_rows() {
        let parsed =
            parse_app_ops(b"Uid mode: CAMERA: allow\nnot an appops row\nREAD_CONTACTS: ignore\n")
                .expect("valid rows survive an isolated malformed row");
        assert_eq!(parsed.malformed_rows, 1);
        assert_eq!(parsed.operations.len(), 2);
        assert!(
            parsed
                .operations
                .iter()
                .any(|operation| operation.identifier.eq_ignore_ascii_case("CAMERA"))
        );
    }

    #[test]
    fn malformed_appops_modes_and_operation_names_fail_closed() {
        let missing_delimiter = parse_app_ops(b"SYSTEM_ALERT_WINDOW allow")
            .expect_err("unrecognized row is rejected when no usable rows remain");
        assert_eq!(missing_delimiter.malformed_rows, 1);
        let invalid_identifier = parse_app_ops(b"bad name: allow")
            .expect_err("invalid operation name is rejected when no usable rows remain");
        assert_eq!(invalid_identifier.malformed_rows, 1);
        assert!(parse_app_ops(&[0xff]).is_err());
    }

    #[test]
    fn settings_sources_are_profile_scoped_and_validate_components() {
        let enabled = parse_enabled_components(
            b"com.example.app/.ReaderService:com.other.app/com.other.Service",
        )
        .expect("valid setting");
        assert_eq!(enabled.len(), 2);
        assert!(parse_enabled_components(b"com.example.app/Reader Service").is_err());
        assert_eq!(
            parse_enabled_components(b"null").expect("unset setting"),
            Vec::<String>::new()
        );
        assert_eq!(parse_always_on_vpn_package(b"null"), Ok(None));
        assert_eq!(
            parse_always_on_vpn_package(b"com.example.vpn"),
            Ok(Some("com.example.vpn".to_owned()))
        );
        assert!(parse_always_on_vpn_package(b"com.example.vpn;evil").is_err());
    }

    #[test]
    fn admin_and_battery_parsers_keep_user_and_device_wide_scopes_explicit() {
        let admins = parse_device_admin_components(
            b"  Enabled Device Admins (User 0, provisioningState: 0):\n      com.example.app/.AdminReceiver:\n        uid=10001\n  Enabled Device Admins (User 10, provisioningState: 0):\n      com.other/.Admin:\n",
            AndroidUserId::from_raw(0),
        )
        .expect("selected user admin block");
        assert_eq!(admins, vec!["com.example.app/.AdminReceiver"]);
        let exemptions = parse_device_idle_exemptions(
            b"Whitelist system apps:\ncom.system.app\nWhitelist user apps:\ncom.example.app\nWhitelist all app ids:\n1000\n",
        )
        .expect("full battery lists");
        assert!(exemptions.contains(&"com.example.app".to_owned()));
        assert!(parse_device_idle_exemptions(b"Whitelist user apps:\n").is_err());
    }

    #[test]
    fn package_dump_absence_of_service_declaration_is_not_a_negative_finding() {
        let parsed = parse_package_permissions(
            b"Package [com.example.app] (abcd):\n  requested permissions:\n    android.permission.INTERNET\n",
            "com.example.app",
            AndroidUserId::from_raw(0),
        )
        .expect("valid package section");
        assert!(parsed.accessibility_components.is_empty());
        assert!(parsed.notification_listener_components.is_empty());
    }
}
