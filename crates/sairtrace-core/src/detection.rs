//! Deterministic, explainable threat assessment and bounded scan orchestration.
//!
//! The engine evaluates observations only. It does not execute device commands,
//! make network requests, assign malware probabilities, or modify a device.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::{
    application::{
        AndroidUserId, ApplicationApkMetadata, ApplicationIconState, ApplicationInventory,
        ApplicationKind, ApplicationLabelState, InstalledApplication, Observation,
    },
    device::{CancellationToken, DeviceError, DeviceErrorCode, DeviceId, DeviceOperationStage},
    permission::{
        AppOpsMode, ApplicationPermissionReport, PermissionGrantState,
        PermissionReportCompleteness, SpecialAccessKind, SpecialAccessState,
    },
};

pub const RULE_BLANK_LABEL_AND_ICON_ACCESS: &str = "SAIRTRACE-COMB-001/v1";
pub const RULE_SENSITIVE_CAPABILITY_AND_ACCESS: &str = "SAIRTRACE-COMB-002/v1";
pub const RULE_MULTIPLE_HIGH_IMPACT_ACCESS: &str = "SAIRTRACE-COMB-003/v1";
pub const RULE_RECENT_SHELL_INSTALL_WITH_ACCESS: &str = "SAIRTRACE-SRC-001/v1";
pub const RULE_INCOMPLETE_APPLICATION_IDENTITY: &str = "SAIRTRACE-IDENTITY-001/v1";

const SENSITIVE_PERMISSIONS: &[&str] = &[
    "android.permission.READ_SMS",
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanStrategy {
    Quick,
    Smart,
    Deep,
}

impl ScanStrategy {
    pub const fn recommended_default() -> Self {
        Self::Smart
    }

    pub const fn budgets(self) -> ScanBudgets {
        match self {
            Self::Quick => ScanBudgets {
                max_permission_inspections: 0,
                max_metadata_inspections: 0,
                max_apk_transfer_bytes: 0,
                max_staging_bytes: 0,
                max_duration: Duration::from_secs(60),
                max_concurrent_operations: 1,
            },
            Self::Smart => ScanBudgets {
                max_permission_inspections: 12,
                max_metadata_inspections: 4,
                max_apk_transfer_bytes: 256 * 1024 * 1024,
                max_staging_bytes: 256 * 1024 * 1024,
                max_duration: Duration::from_secs(6 * 60),
                max_concurrent_operations: 1,
            },
            Self::Deep => ScanBudgets {
                max_permission_inspections: 48,
                max_metadata_inspections: 12,
                max_apk_transfer_bytes: 768 * 1024 * 1024,
                max_staging_bytes: 256 * 1024 * 1024,
                max_duration: Duration::from_secs(15 * 60),
                max_concurrent_operations: 1,
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanBudgets {
    pub max_permission_inspections: usize,
    pub max_metadata_inspections: usize,
    /// Aggregate APK bytes for this scan. The adapter enforces the remaining
    /// amount while streaming, before a staged APK can exceed the budget.
    pub max_apk_transfer_bytes: usize,
    /// Peak staged APK bytes. Scan operations are sequential, so at most one
    /// staged APK is live at a time and the adapter receives this bound too.
    pub max_staging_bytes: usize,
    pub max_duration: Duration,
    pub max_concurrent_operations: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceSource {
    PackageManagerInventory,
    ApkResourceExtraction,
    PackageManagerPermissions,
    AppOps,
    SpecialAccessSettings,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceReliability {
    Direct,
    Derived,
    Conflicting,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceFreshness {
    Fresh,
    Stale,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceCollectionState {
    Available,
    Partial,
    Unavailable,
    Unsupported,
    Failed,
    Skipped,
    Stale,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceCode {
    ApplicationKind,
    LauncherVisibility,
    InstallerPackage,
    FirstInstallTime,
    LastUpdateTime,
    ApplicationLabel,
    ApplicationIcon,
    RequestedPermission,
    GrantedPermission,
    AppOperation,
    SpecialAccess,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceProvenance {
    pub source: EvidenceSource,
    pub collection_state: EvidenceCollectionState,
    pub reliability: EvidenceReliability,
    pub freshness: EvidenceFreshness,
    /// Host observation time in Unix milliseconds. Raw device output is never retained.
    pub observed_at_unix_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceFact {
    pub code: EvidenceCode,
    /// A normalized, bounded value such as `granted`, `notVisible`, or a permission ID.
    pub value: String,
    pub provenance: EvidenceProvenance,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConcernLevel {
    ReviewSuggested,
    ElevatedConcern,
    HighConcern,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceConfidence {
    Limited,
    Moderate,
    Strong,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FindingInterpretation {
    ConfirmedObservation,
    InferredConcern,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetectionFinding {
    pub rule_id: &'static str,
    pub concern: ConcernLevel,
    /// Confidence describes the cited observations, not confidence that the app is malicious.
    pub evidence_confidence: EvidenceConfidence,
    pub interpretation: FindingInterpretation,
    pub title: &'static str,
    pub explanation: &'static str,
    pub supporting_evidence: Vec<EvidenceFact>,
    /// Neutral package kind, launcher, installer, and install-history context.
    pub context_evidence: Vec<EvidenceFact>,
    pub counter_evidence: Vec<EvidenceFact>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplicationClassification {
    NoConcerningFindings,
    ReviewSuggested,
    ElevatedConcern,
    HighConcern,
    InsufficientEvidence,
    NotInspected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanSectionState {
    Available,
    Partial,
    Unavailable,
    Unsupported,
    Failed,
    Skipped,
    Stale,
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanSkipReason {
    StrategyBudget,
    AggregateTransferBudget,
    PerApplicationTransferBudget,
    TimeBudget,
    Cancelled,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplicationScanEvidence {
    pub application: InstalledApplication,
    pub metadata: Option<ApplicationApkMetadata>,
    pub metadata_state: ScanSectionState,
    pub metadata_skip_reason: Option<ScanSkipReason>,
    pub metadata_error: Option<DeviceErrorCode>,
    pub metadata_diagnostic: Option<DeviceError>,
    pub permissions: Option<ApplicationPermissionReport>,
    pub permission_state: ScanSectionState,
    pub permission_skip_reason: Option<ScanSkipReason>,
    pub permission_error: Option<DeviceErrorCode>,
    pub permission_diagnostic: Option<DeviceError>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplicationScanResult {
    pub package_id: String,
    pub application_kind: ApplicationKind,
    pub classification: ApplicationClassification,
    pub metadata_state: ScanSectionState,
    pub permission_state: ScanSectionState,
    pub metadata_skip_reason: Option<ScanSkipReason>,
    pub permission_skip_reason: Option<ScanSkipReason>,
    pub metadata_error: Option<DeviceErrorCode>,
    pub permission_error: Option<DeviceErrorCode>,
    pub metadata_diagnostic: Option<DeviceError>,
    pub permission_diagnostic: Option<DeviceError>,
    pub findings: Vec<DetectionFinding>,
    pub evidence: Vec<EvidenceFact>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanCompletion {
    Complete,
    Partial,
    Cancelled,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanCoverage {
    pub inventory_complete: bool,
    pub total_applications: usize,
    pub permission_inspected: usize,
    pub metadata_inspected: usize,
    pub metadata_size_estimates: usize,
    pub metadata_deferred_for_transfer_budget: usize,
    pub metadata_triage_inspected: usize,
    pub metadata_coverage_sampled: usize,
    pub partial_applications: usize,
    pub failed_sections: usize,
    pub skipped_sections: usize,
    pub uninspected_applications: usize,
    pub apk_transfer_bytes: usize,
    pub peak_staging_bytes: usize,
    pub max_concurrent_operations: usize,
    pub elapsed_milliseconds: u64,
    pub budget: ScanBudgets,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanReport {
    pub device_id: DeviceId,
    pub session_revision: u64,
    pub user_id: AndroidUserId,
    pub strategy: ScanStrategy,
    pub completion: ScanCompletion,
    pub coverage: ScanCoverage,
    pub applications: Vec<ApplicationScanResult>,
    pub findings: Vec<(String, DetectionFinding)>,
    pub generated_at_unix_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanProgress {
    pub device_id: DeviceId,
    pub session_revision: u64,
    pub user_id: AndroidUserId,
    pub strategy: ScanStrategy,
    pub stage: ScanStage,
    pub completed: usize,
    pub total: usize,
    pub current_package_id: Option<String>,
    pub newly_observed_findings: Vec<(String, DetectionFinding)>,
    pub apk_transfer_bytes: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanStage {
    Inventory,
    PermissionInspection,
    MetadataInspection,
    Finalizing,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollectedApplicationEvidence {
    pub application: InstalledApplication,
    pub metadata: Option<ApplicationApkMetadata>,
    pub metadata_state: ScanSectionState,
    pub permissions: Option<ApplicationPermissionReport>,
    pub permission_state: ScanSectionState,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NormalizedApplicationEvidence {
    pub package_id: String,
    pub application_kind: ApplicationKind,
    pub metadata_state: ScanSectionState,
    pub permission_state: ScanSectionState,
    pub facts: Vec<EvidenceFact>,
    confirmed_blank_label: bool,
    confirmed_absent_icon: bool,
    sensitive_granted_permission: bool,
    active_access: Vec<SpecialAccessKind>,
    active_overlay: bool,
    active_accessibility: bool,
    active_device_admin: bool,
    shell_installed: bool,
    recently_installed: bool,
}

pub trait ScanDataSource: Send + Sync {
    fn validate_selected_session(
        &self,
        expected_device_id: DeviceId,
        expected_session_revision: u64,
        cancellation: &CancellationToken,
    ) -> Result<(), DeviceError>;

    fn read_inventory(
        &self,
        user_id: AndroidUserId,
        cancellation: &CancellationToken,
    ) -> Result<ApplicationInventory, DeviceError>;

    fn read_permissions(
        &self,
        user_id: AndroidUserId,
        package_id: &str,
        cancellation: &CancellationToken,
    ) -> Result<ApplicationPermissionReport, DeviceError>;

    /// Returns an upper bound on the APK bytes needed for this locale, without
    /// transferring archive contents. A zero value means a valid metadata cache hit.
    fn estimate_metadata_transfer_bytes(
        &self,
        user_id: AndroidUserId,
        package_id: &str,
        locale: &str,
        cancellation: &CancellationToken,
    ) -> Result<usize, DeviceError>;

    fn read_metadata_with_budget(
        &self,
        user_id: AndroidUserId,
        package_id: &str,
        locale: &str,
        max_transfer_bytes: usize,
        max_staging_bytes: usize,
        cancellation: &CancellationToken,
    ) -> Result<ApplicationApkMetadata, DeviceError>;

    fn validate_session(
        &self,
        device_id: DeviceId,
        session_revision: u64,
        user_id: AndroidUserId,
        cancellation: &CancellationToken,
    ) -> Result<(), DeviceError>;
}

pub fn normalize_evidence(
    collected: &CollectedApplicationEvidence,
    observed_at_unix_ms: u64,
) -> NormalizedApplicationEvidence {
    let mut facts = Vec::new();
    let shell_installed = matches!(
        &collected.application.installer_package,
        Observation::Available(installer) if installer == "com.android.shell"
    );
    let recently_installed = match &collected.application.first_install_time {
        Observation::Available(timestamp) => is_recent_install(timestamp, observed_at_unix_ms),
        _ => false,
    };
    let mut push = |code, value: String, source, state, reliability| {
        let collection_state = match state {
            ScanSectionState::Available => EvidenceCollectionState::Available,
            ScanSectionState::Partial => EvidenceCollectionState::Partial,
            ScanSectionState::Unavailable => EvidenceCollectionState::Unavailable,
            ScanSectionState::Unsupported => EvidenceCollectionState::Unsupported,
            ScanSectionState::Failed => EvidenceCollectionState::Failed,
            ScanSectionState::Skipped => EvidenceCollectionState::Skipped,
            ScanSectionState::Stale => EvidenceCollectionState::Stale,
            ScanSectionState::Cancelled => EvidenceCollectionState::Unavailable,
        };
        let bounded_value: String = value
            .chars()
            .filter(|character| !character.is_control())
            .take(512)
            .collect();
        facts.push(EvidenceFact {
            code,
            value: bounded_value,
            provenance: EvidenceProvenance {
                source,
                collection_state,
                reliability,
                freshness: if state == ScanSectionState::Stale {
                    EvidenceFreshness::Stale
                } else if matches!(
                    state,
                    ScanSectionState::Available | ScanSectionState::Partial
                ) {
                    EvidenceFreshness::Fresh
                } else {
                    EvidenceFreshness::Unknown
                },
                observed_at_unix_ms: matches!(
                    state,
                    ScanSectionState::Available | ScanSectionState::Partial
                )
                .then_some(observed_at_unix_ms),
            },
        });
    };

    push(
        EvidenceCode::ApplicationKind,
        format!("{:?}", collected.application.kind),
        EvidenceSource::PackageManagerInventory,
        ScanSectionState::Available,
        EvidenceReliability::Direct,
    );
    push(
        EvidenceCode::LauncherVisibility,
        format!("{:?}", collected.application.launcher_visibility),
        EvidenceSource::PackageManagerInventory,
        ScanSectionState::Available,
        EvidenceReliability::Direct,
    );
    push(
        EvidenceCode::InstallerPackage,
        string_observation_text(&collected.application.installer_package),
        EvidenceSource::PackageManagerInventory,
        ScanSectionState::Available,
        EvidenceReliability::Direct,
    );
    push(
        EvidenceCode::FirstInstallTime,
        string_observation_text(&collected.application.first_install_time),
        EvidenceSource::PackageManagerInventory,
        ScanSectionState::Available,
        EvidenceReliability::Direct,
    );
    push(
        EvidenceCode::LastUpdateTime,
        string_observation_text(&collected.application.last_update_time),
        EvidenceSource::PackageManagerInventory,
        ScanSectionState::Available,
        EvidenceReliability::Direct,
    );

    let mut confirmed_blank_label = false;
    let mut confirmed_absent_icon = false;
    if let Some(metadata) = &collected.metadata {
        let metadata_was_observed = matches!(
            collected.metadata_state,
            ScanSectionState::Available | ScanSectionState::Partial
        );
        let available_label = metadata.labels.iter().any(|label| {
            label.state == ApplicationLabelState::Available
                && label
                    .value
                    .as_ref()
                    .is_some_and(|value| !value.trim().is_empty())
        });
        confirmed_blank_label = metadata_was_observed
            && !available_label
            && metadata.labels.iter().any(|label| {
                matches!(
                    label.state,
                    ApplicationLabelState::Blank | ApplicationLabelState::WhitespaceOnly
                )
            });
        for label in &metadata.labels {
            push(
                EvidenceCode::ApplicationLabel,
                format!("{}:{:?}", label.locale, label.state),
                EvidenceSource::ApkResourceExtraction,
                collected.metadata_state,
                EvidenceReliability::Direct,
            );
        }
        let icon_resource_failed = metadata.warnings.iter().any(|warning| {
            matches!(
                warning.code,
                crate::application::ApplicationMetadataWarningCode::IconResourceOutputLimit
                    | crate::application::ApplicationMetadataWarningCode::IconResourceScanLimit
                    | crate::application::ApplicationMetadataWarningCode::IconAssetLimit
                    | crate::application::ApplicationMetadataWarningCode::IconFrameworkResourceUnavailable
                    | crate::application::ApplicationMetadataWarningCode::IconResourceFormatUnsupported
                    | crate::application::ApplicationMetadataWarningCode::IconAssetUnavailable
            )
        });
        confirmed_absent_icon = metadata_was_observed
            && !icon_resource_failed
            && matches!(
                metadata.icon.state,
                ApplicationIconState::Missing | ApplicationIconState::FullyTransparent
            );
        push(
            EvidenceCode::ApplicationIcon,
            format!(
                "{:?}{}",
                metadata.icon.state,
                if metadata.icon.adaptive {
                    " (adaptive)"
                } else {
                    ""
                }
            ),
            EvidenceSource::ApkResourceExtraction,
            collected.metadata_state,
            if icon_resource_failed {
                EvidenceReliability::Unknown
            } else {
                EvidenceReliability::Direct
            },
        );
    }

    let mut sensitive_granted_permission = false;
    let mut active_access = Vec::new();
    let mut active_overlay = false;
    let mut active_accessibility = false;
    let mut active_device_admin = false;
    if let Some(report) = &collected.permissions {
        let permission_section_was_observed = matches!(
            collected.permission_state,
            ScanSectionState::Available | ScanSectionState::Partial
        );
        if permission_section_was_observed
            && let Observation::Available(permissions) = &report.permissions
        {
            for permission in permissions {
                if permission.request_state == crate::permission::PermissionRequestState::Requested
                {
                    push(
                        EvidenceCode::RequestedPermission,
                        permission.identifier.clone(),
                        EvidenceSource::PackageManagerPermissions,
                        collected.permission_state,
                        EvidenceReliability::Direct,
                    );
                }
                if permission.grant_state == PermissionGrantState::Granted {
                    push(
                        EvidenceCode::GrantedPermission,
                        permission.identifier.clone(),
                        EvidenceSource::PackageManagerPermissions,
                        collected.permission_state,
                        EvidenceReliability::Direct,
                    );
                    sensitive_granted_permission |= permission.request_state
                        == crate::permission::PermissionRequestState::Requested
                        && SENSITIVE_PERMISSIONS.contains(&permission.identifier.as_str());
                }
            }
        }
        if permission_section_was_observed && let Observation::Available(ops) = &report.app_ops {
            for op in ops {
                push(
                    EvidenceCode::AppOperation,
                    format!("{}:{:?}", op.identifier, op.mode),
                    EvidenceSource::AppOps,
                    collected.permission_state,
                    if op.mode == AppOpsMode::Unknown {
                        EvidenceReliability::Unknown
                    } else {
                        EvidenceReliability::Direct
                    },
                );
            }
        }
        for access in &report.special_access {
            let state_enabled = matches!(
                access.state,
                Observation::Available(SpecialAccessState::Enabled)
            ) || matches!(
                access.state,
                Observation::Available(SpecialAccessState::Exempt)
            );
            let state_explicitly_off = matches!(
                access.state,
                Observation::Available(
                    SpecialAccessState::NotEnabled
                        | SpecialAccessState::Denied
                        | SpecialAccessState::NotConfigured
                        | SpecialAccessState::NotExempt
                )
            );
            let app_op_allowed =
                matches!(access.app_op, Observation::Available(AppOpsMode::Allowed));
            let app_op_explicitly_off = matches!(
                access.app_op,
                Observation::Available(AppOpsMode::Ignored | AppOpsMode::Errored)
            );
            let active_component = match &access.active_components {
                Observation::Available(components) => components
                    .iter()
                    .any(|component| component_belongs_to_package(component, &report.package_id)),
                _ => false,
            };
            let access_conflicts = (state_explicitly_off && (app_op_allowed || active_component))
                || (state_enabled && app_op_explicitly_off);
            let enabled = !access_conflicts && (state_enabled || app_op_allowed);
            let package_scoped_enabled = permission_section_was_observed
                && !access_conflicts
                && match access.kind {
                    SpecialAccessKind::Accessibility
                    | SpecialAccessKind::DeviceAdministrator
                    | SpecialAccessKind::NotificationListener => active_component,
                    // The rootless probe reads the always-on VPN provider
                    // setting, which does not establish that a VPN tunnel is
                    // currently active.
                    SpecialAccessKind::Vpn => false,
                    SpecialAccessKind::BatteryOptimizationExemption => false,
                    _ => enabled,
                };
            if package_scoped_enabled && !active_access.contains(&access.kind) {
                active_access.push(access.kind);
            }
            active_overlay |= access.kind == SpecialAccessKind::Overlay && package_scoped_enabled;
            active_accessibility |=
                access.kind == SpecialAccessKind::Accessibility && package_scoped_enabled;
            active_device_admin |=
                access.kind == SpecialAccessKind::DeviceAdministrator && package_scoped_enabled;
            push(
                EvidenceCode::SpecialAccess,
                format!(
                    "{:?}:{}",
                    access.kind,
                    if package_scoped_enabled {
                        "enabled".to_owned()
                    } else {
                        observation_text(&access.state)
                    }
                ),
                EvidenceSource::SpecialAccessSettings,
                collected.permission_state,
                if access_conflicts {
                    EvidenceReliability::Conflicting
                } else if package_scoped_enabled {
                    EvidenceReliability::Direct
                } else {
                    EvidenceReliability::Unknown
                },
            );
        }
    }

    facts.sort_by(|left, right| {
        (left.code as u8, left.value.as_str()).cmp(&(right.code as u8, right.value.as_str()))
    });
    NormalizedApplicationEvidence {
        package_id: collected.application.package_id.clone(),
        application_kind: collected.application.kind,
        metadata_state: collected.metadata_state,
        permission_state: collected.permission_state,
        facts,
        confirmed_blank_label,
        confirmed_absent_icon,
        sensitive_granted_permission,
        active_access,
        active_overlay,
        active_accessibility,
        active_device_admin,
        shell_installed,
        recently_installed,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EvidenceSelector {
    BlankLabel,
    AbsentIcon,
    SensitiveGrantedPermission,
    ActiveSpecialAccess(SpecialAccessKind),
    AnyActiveSpecialAccess,
    ShellInstaller,
    RecentFirstInstall,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleMatch {
    pub rule_id: &'static str,
    pub concern: ConcernLevel,
    pub title: &'static str,
    pub explanation: &'static str,
    selectors: Vec<EvidenceSelector>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContextualAssessment {
    pub rule_match: RuleMatch,
    pub evidence_confidence: EvidenceConfidence,
    pub supporting_evidence: Vec<EvidenceFact>,
    pub context_evidence: Vec<EvidenceFact>,
}

pub fn evaluate_rules(evidence: &NormalizedApplicationEvidence) -> Vec<RuleMatch> {
    let mut matches = Vec::new();
    let concealment_pair = evidence.confirmed_blank_label && evidence.confirmed_absent_icon;
    let active_powerful_access = !evidence.active_access.is_empty();

    if evidence.confirmed_blank_label || evidence.confirmed_absent_icon {
        let mut selectors = Vec::new();
        if evidence.confirmed_blank_label {
            selectors.push(EvidenceSelector::BlankLabel);
        }
        if evidence.confirmed_absent_icon {
            selectors.push(EvidenceSelector::AbsentIcon);
        }
        matches.push(RuleMatch {
            rule_id: RULE_INCOMPLETE_APPLICATION_IDENTITY,
            concern: ConcernLevel::ReviewSuggested,
            title: "Application identity metadata is incomplete",
            explanation: "APK inspection confirmed a blank application label or a missing/fully transparent app icon. Background and framework packages can legitimately lack a user-facing identity; review this observation in context. It is not evidence of malware by itself.",
            selectors,
        });
    }

    if concealment_pair && active_powerful_access {
        matches.push(RuleMatch {
            rule_id: RULE_BLANK_LABEL_AND_ICON_ACCESS,
            concern: ConcernLevel::ReviewSuggested,
            title: "Hidden appearance combined with enabled access",
            explanation: "The package has a confirmed blank label and missing or transparent icon, alongside an enabled special access. Review the package and whether that access is expected.",
            selectors: vec![EvidenceSelector::BlankLabel, EvidenceSelector::AbsentIcon, EvidenceSelector::AnyActiveSpecialAccess],
        });
    }

    if evidence.sensitive_granted_permission
        && evidence.active_overlay
        && evidence.active_accessibility
    {
        matches.push(RuleMatch {
            rule_id: RULE_SENSITIVE_CAPABILITY_AND_ACCESS,
            concern: ConcernLevel::ElevatedConcern,
            title: "Sensitive capability combined with overlay and accessibility access",
            explanation: "Android reports a granted sensitive permission together with enabled overlay and accessibility access for this package. These capabilities can be legitimate; check that they match the app's purpose.",
            selectors: vec![
                EvidenceSelector::SensitiveGrantedPermission,
                EvidenceSelector::ActiveSpecialAccess(SpecialAccessKind::Overlay),
                EvidenceSelector::ActiveSpecialAccess(SpecialAccessKind::Accessibility),
            ],
        });
    }

    if evidence.shell_installed
        && evidence.recently_installed
        && evidence.sensitive_granted_permission
        && !evidence.active_access.is_empty()
    {
        matches.push(RuleMatch {
            rule_id: RULE_RECENT_SHELL_INSTALL_WITH_ACCESS,
            concern: ConcernLevel::ReviewSuggested,
            title: "Recent shell-installed package with sensitive granted access",
            explanation: "Android reports that this package was recently installed through the ADB shell, has a granted sensitive permission, and has an enabled special access. Development and administrator setup can produce this pattern; confirm that the install and access are expected.",
            selectors: vec![
                EvidenceSelector::ShellInstaller,
                EvidenceSelector::RecentFirstInstall,
                EvidenceSelector::SensitiveGrantedPermission,
                EvidenceSelector::AnyActiveSpecialAccess,
            ],
        });
    }

    if concealment_pair && evidence.active_accessibility && evidence.active_device_admin {
        matches.push(RuleMatch {
            rule_id: RULE_MULTIPLE_HIGH_IMPACT_ACCESS,
            concern: ConcernLevel::HighConcern,
            title: "Concealment indicators combined with accessibility and administrator access",
            explanation: "A confirmed blank label and unavailable icon occur together with enabled accessibility and device-administrator access. This combination warrants prompt manual review; it is not a malware verdict.",
            selectors: vec![
                EvidenceSelector::BlankLabel,
                EvidenceSelector::AbsentIcon,
                EvidenceSelector::ActiveSpecialAccess(SpecialAccessKind::Accessibility),
                EvidenceSelector::ActiveSpecialAccess(SpecialAccessKind::DeviceAdministrator),
            ],
        });
    }

    matches.sort_by_key(|item| item.rule_id);
    matches
}

/// Contextual assessment preserves package/install/launcher facts without treating them as trust or threat proof.
pub fn assess_context(
    evidence: &NormalizedApplicationEvidence,
    rule_matches: Vec<RuleMatch>,
) -> Vec<ContextualAssessment> {
    let context_evidence: Vec<_> = evidence
        .facts
        .iter()
        .filter(|fact| {
            matches!(
                fact.code,
                EvidenceCode::ApplicationKind
                    | EvidenceCode::LauncherVisibility
                    | EvidenceCode::InstallerPackage
                    | EvidenceCode::FirstInstallTime
                    | EvidenceCode::LastUpdateTime
            )
        })
        .cloned()
        .collect();

    rule_matches
        .into_iter()
        .map(|rule_match| {
            let supporting_evidence: Vec<_> = evidence
                .facts
                .iter()
                .filter(|fact| {
                    rule_match
                        .selectors
                        .iter()
                        .any(|selector| selector_matches(*selector, fact))
                })
                .cloned()
                .collect();
            let evidence_confidence = if !supporting_evidence.is_empty()
                && supporting_evidence.iter().all(|fact| {
                    fact.provenance.collection_state == EvidenceCollectionState::Available
                        && fact.provenance.reliability == EvidenceReliability::Direct
                        && fact.provenance.freshness == EvidenceFreshness::Fresh
                }) {
                EvidenceConfidence::Strong
            } else if supporting_evidence.iter().any(|fact| {
                fact.provenance.reliability == EvidenceReliability::Direct
                    && fact.provenance.freshness == EvidenceFreshness::Fresh
            }) {
                EvidenceConfidence::Moderate
            } else {
                EvidenceConfidence::Limited
            };
            ContextualAssessment {
                rule_match,
                evidence_confidence,
                supporting_evidence,
                context_evidence: context_evidence.clone(),
            }
        })
        .collect()
}

fn selector_matches(selector: EvidenceSelector, fact: &EvidenceFact) -> bool {
    match selector {
        EvidenceSelector::BlankLabel => {
            fact.code == EvidenceCode::ApplicationLabel
                && fact
                    .value
                    .rsplit(':')
                    .next()
                    .is_some_and(|state| matches!(state, "Blank" | "WhitespaceOnly"))
        }
        EvidenceSelector::AbsentIcon => {
            fact.code == EvidenceCode::ApplicationIcon
                && (fact.value.starts_with("Missing") || fact.value.starts_with("FullyTransparent"))
        }
        EvidenceSelector::SensitiveGrantedPermission => {
            fact.code == EvidenceCode::GrantedPermission
                && SENSITIVE_PERMISSIONS.contains(&fact.value.as_str())
        }
        EvidenceSelector::ActiveSpecialAccess(kind) => {
            fact.code == EvidenceCode::SpecialAccess && fact.value == format!("{kind:?}:enabled")
        }
        EvidenceSelector::AnyActiveSpecialAccess => {
            fact.code == EvidenceCode::SpecialAccess && fact.value.ends_with(":enabled")
        }
        EvidenceSelector::ShellInstaller => {
            fact.code == EvidenceCode::InstallerPackage
                && fact.value == "available:com.android.shell"
        }
        EvidenceSelector::RecentFirstInstall => {
            fact.code == EvidenceCode::FirstInstallTime
                && fact
                    .value
                    .strip_prefix("available:")
                    .is_some_and(|timestamp| {
                        fact.provenance
                            .observed_at_unix_ms
                            .is_some_and(|observed_at| is_recent_install(timestamp, observed_at))
                    })
        }
    }
}

pub fn generate_findings(assessments: Vec<ContextualAssessment>) -> Vec<DetectionFinding> {
    let mut findings: Vec<_> = assessments.into_iter().map(|assessment| DetectionFinding {
        rule_id: assessment.rule_match.rule_id,
        concern: assessment.rule_match.concern,
        evidence_confidence: assessment.evidence_confidence,
        interpretation: if assessment.rule_match.rule_id == RULE_INCOMPLETE_APPLICATION_IDENTITY {
            FindingInterpretation::ConfirmedObservation
        } else {
            FindingInterpretation::InferredConcern
        },
        title: assessment.rule_match.title,
        explanation: assessment.rule_match.explanation,
        supporting_evidence: assessment.supporting_evidence,
        context_evidence: assessment.context_evidence,
        counter_evidence: Vec::new(),
        limitations: vec![
            "This is a deterministic review indicator, not a finding that the application is malicious.",
            "Legitimate applications can use these capabilities; confirm the publisher and expected behavior independently.",
            "Android profile visibility and rootless ADB limit what SairTrace can observe.",
        ],
    }).collect();
    findings.sort_by_key(|item| item.rule_id);
    findings
}

pub fn detect_findings(evidence: &NormalizedApplicationEvidence) -> Vec<DetectionFinding> {
    generate_findings(assess_context(evidence, evaluate_rules(evidence)))
}

pub fn classify_application(
    findings: &[DetectionFinding],
    metadata_state: ScanSectionState,
    permission_state: ScanSectionState,
) -> ApplicationClassification {
    if findings
        .iter()
        .any(|item| item.concern == ConcernLevel::HighConcern)
    {
        ApplicationClassification::HighConcern
    } else if findings
        .iter()
        .any(|item| item.concern == ConcernLevel::ElevatedConcern)
    {
        ApplicationClassification::ElevatedConcern
    } else if !findings.is_empty() {
        ApplicationClassification::ReviewSuggested
    } else if metadata_state == ScanSectionState::Skipped
        && permission_state == ScanSectionState::Skipped
    {
        ApplicationClassification::NotInspected
    } else if metadata_state == ScanSectionState::Available
        && permission_state == ScanSectionState::Available
    {
        ApplicationClassification::NoConcerningFindings
    } else {
        ApplicationClassification::InsufficientEvidence
    }
}

pub fn build_application_result(evidence: &ApplicationScanEvidence) -> ApplicationScanResult {
    let collected = CollectedApplicationEvidence {
        application: evidence.application.clone(),
        metadata: evidence.metadata.clone(),
        metadata_state: evidence.metadata_state,
        permissions: evidence.permissions.clone(),
        permission_state: evidence.permission_state,
    };
    let normalized = normalize_evidence(&collected, unix_milliseconds());
    let findings = detect_findings(&normalized);
    let classification = classify_application(
        &findings,
        evidence.metadata_state,
        evidence.permission_state,
    );
    let mut limitations = vec![
        "An unavailable or skipped section is not evidence that an application is safe or that a capability is denied.",
        "Application kind, installer identity, and launcher visibility are context only and do not establish trust or maliciousness.",
    ];
    if evidence.metadata.as_ref().is_some_and(|metadata| {
        metadata.warnings.iter().any(|warning| warning.code == crate::application::ApplicationMetadataWarningCode::IconFrameworkResourceUnavailable)
    }) {
        limitations.push("A framework-owned icon could not be resolved from the selected APK; it is not treated as a missing icon.");
    }
    ApplicationScanResult {
        package_id: evidence.application.package_id.clone(),
        application_kind: evidence.application.kind,
        classification,
        metadata_state: evidence.metadata_state,
        permission_state: evidence.permission_state,
        metadata_skip_reason: evidence.metadata_skip_reason,
        permission_skip_reason: evidence.permission_skip_reason,
        metadata_error: evidence.metadata_error,
        permission_error: evidence.permission_error,
        metadata_diagnostic: evidence.metadata_diagnostic,
        permission_diagnostic: evidence.permission_diagnostic,
        findings,
        evidence: normalized.facts,
        limitations,
    }
}

pub fn run_scan(
    source: &dyn ScanDataSource,
    expected_device_id: DeviceId,
    expected_session_revision: u64,
    user_id: AndroidUserId,
    strategy: ScanStrategy,
    cancellation: &CancellationToken,
    mut on_progress: impl FnMut(ScanProgress),
) -> Result<ScanReport, DeviceError> {
    let started = Instant::now();
    let budget = strategy.budgets();
    let scan_cancellation = cancellation.with_timeout(budget.max_duration);
    source
        .validate_selected_session(
            expected_device_id,
            expected_session_revision,
            &scan_cancellation,
        )
        .map_err(|error| error.with_stage(DeviceOperationStage::ScanPreflight))?;
    let inventory = source
        .read_inventory(user_id, &scan_cancellation)
        .map_err(|error| error.with_stage(DeviceOperationStage::ScanInventory))?;
    let device_id = inventory.device_id;
    let session_revision = inventory.session_revision;
    if device_id != expected_device_id || session_revision != expected_session_revision {
        return Err(DeviceError::new(DeviceErrorCode::SelectionExpired));
    }
    let progress_identity = ScanProgressIdentity {
        device_id,
        session_revision,
        user_id,
        strategy,
    };
    let inventory_is_complete =
        inventory.completeness == crate::application::InventoryCompleteness::Complete;
    let apps = inventory.applications;
    let observed_at = unix_milliseconds();
    let total = apps.len();
    on_progress(ScanProgress {
        device_id,
        session_revision,
        user_id,
        strategy,
        stage: ScanStage::Inventory,
        completed: total,
        total,
        current_package_id: None,
        newly_observed_findings: Vec::new(),
        apk_transfer_bytes: 0,
    });

    let mut collected: Vec<_> = apps
        .into_iter()
        .map(|application| ApplicationScanEvidence {
            application,
            metadata: None,
            metadata_state: ScanSectionState::Skipped,
            metadata_skip_reason: Some(ScanSkipReason::StrategyBudget),
            metadata_error: None,
            metadata_diagnostic: None,
            permissions: None,
            permission_state: ScanSectionState::Skipped,
            permission_skip_reason: Some(ScanSkipReason::StrategyBudget),
            permission_error: None,
            permission_diagnostic: None,
        })
        .collect();
    let permission_order = permission_candidates(&collected, strategy, observed_at);
    let permission_total = permission_order
        .len()
        .min(budget.max_permission_inspections);
    let mut permission_count = 0usize;
    let mut metadata_count = 0usize;
    let mut metadata_size_estimates = 0usize;
    let mut metadata_deferred_for_transfer_budget = 0usize;
    let mut transfer_bytes = 0usize;
    let mut peak_staging_bytes = 0usize;
    let mut completion = ScanCompletion::Complete;
    let mut completed = 0usize;

    for (ordinal, index) in permission_order
        .iter()
        .take(permission_total)
        .copied()
        .enumerate()
    {
        if scan_cancellation.is_cancelled() {
            completion = if scan_cancellation.is_timed_out() {
                ScanCompletion::Partial
            } else {
                ScanCompletion::Cancelled
            };
            if scan_cancellation.is_timed_out() {
                for pending in permission_order
                    .iter()
                    .skip(ordinal)
                    .take(permission_total.saturating_sub(ordinal))
                {
                    collected[*pending].permission_skip_reason = Some(ScanSkipReason::TimeBudget);
                }
            } else {
                for pending in permission_order
                    .iter()
                    .skip(ordinal)
                    .take(permission_total.saturating_sub(ordinal))
                {
                    collected[*pending].permission_skip_reason = Some(ScanSkipReason::Cancelled);
                }
            }
            break;
        }
        if started.elapsed() >= budget.max_duration {
            completion = ScanCompletion::Partial;
            for pending in permission_order
                .iter()
                .skip(ordinal)
                .take(permission_total.saturating_sub(ordinal))
            {
                collected[*pending].permission_skip_reason = Some(ScanSkipReason::TimeBudget);
            }
            break;
        }
        let package_id = collected[index].application.package_id.clone();
        collected[index].permission_skip_reason = None;
        on_progress(progress_for(
            progress_identity,
            ScanStage::PermissionInspection,
            completed,
            permission_total,
            Some(package_id.clone()),
            transfer_bytes,
        ));
        permission_count += 1;
        match source.read_permissions(user_id, &package_id, &scan_cancellation) {
            Ok(report) => {
                validate_report_binding(&report, device_id, session_revision, user_id, &package_id)
                    .map_err(|error| {
                        error.with_stage(DeviceOperationStage::ScanPermissionInspection)
                    })?;
                collected[index].permission_state =
                    if report.completeness == PermissionReportCompleteness::Complete {
                        ScanSectionState::Available
                    } else {
                        ScanSectionState::Partial
                    };
                collected[index].permissions = Some(report);
            }
            Err(error) if is_stale_error(error.code) => {
                return Err(error.with_stage(DeviceOperationStage::ScanPermissionInspection));
            }
            Err(error) if error.code == DeviceErrorCode::Cancelled => {
                collected[index].permission_state = ScanSectionState::Cancelled;
                collected[index].permission_error = Some(error.code);
                collected[index].permission_diagnostic =
                    Some(error.with_stage(DeviceOperationStage::ScanPermissionInspection));
                completion = if scan_cancellation.is_timed_out() {
                    ScanCompletion::Partial
                } else {
                    ScanCompletion::Cancelled
                };
                break;
            }
            Err(error) => {
                collected[index].permission_state = ScanSectionState::Failed;
                collected[index].permission_error = Some(error.code);
                collected[index].permission_diagnostic =
                    Some(error.with_stage(DeviceOperationStage::ScanPermissionInspection));
                completion = ScanCompletion::Partial;
            }
        }
        completed += 1;
        let current = build_application_result(&collected[index]);
        on_progress(ScanProgress {
            device_id,
            session_revision,
            user_id,
            strategy,
            stage: ScanStage::PermissionInspection,
            completed,
            total: permission_total,
            current_package_id: Some(package_id.clone()),
            newly_observed_findings: current
                .findings
                .into_iter()
                .map(|item| (package_id.clone(), item))
                .collect(),
            apk_transfer_bytes: transfer_bytes,
        });
        if completion == ScanCompletion::Cancelled {
            break;
        }
    }

    let metadata_order = metadata_candidates(&collected, strategy, observed_at);
    let metadata_total = metadata_order.len().min(budget.max_metadata_inspections);
    completed = 0;
    let mut metadata_triage_count = 0usize;
    let mut metadata_coverage_sample_count = 0usize;
    if completion == ScanCompletion::Cancelled {
        for app in &mut collected {
            if app.metadata_state == ScanSectionState::Skipped {
                app.metadata_skip_reason = Some(ScanSkipReason::Cancelled);
            }
        }
    }
    for (ordinal, (index, metadata_reason)) in metadata_order
        .iter()
        .take(metadata_total)
        .map(|candidate| (candidate.index, candidate.reason))
        .enumerate()
    {
        if completion == ScanCompletion::Cancelled || scan_cancellation.is_cancelled() {
            completion = if scan_cancellation.is_timed_out() {
                ScanCompletion::Partial
            } else {
                ScanCompletion::Cancelled
            };
            let skip_reason = if completion == ScanCompletion::Cancelled {
                ScanSkipReason::Cancelled
            } else {
                ScanSkipReason::TimeBudget
            };
            for pending in metadata_order
                .iter()
                .skip(ordinal)
                .take(metadata_total.saturating_sub(ordinal))
            {
                collected[pending.index].metadata_skip_reason = Some(skip_reason);
            }
            break;
        }
        if started.elapsed() >= budget.max_duration {
            completion = ScanCompletion::Partial;
            for pending in metadata_order
                .iter()
                .skip(ordinal)
                .take(metadata_total.saturating_sub(ordinal))
            {
                collected[pending.index].metadata_skip_reason = Some(ScanSkipReason::TimeBudget);
            }
            break;
        }
        let remaining = budget.max_apk_transfer_bytes.saturating_sub(transfer_bytes);
        if remaining <= 1 {
            completion = ScanCompletion::Partial;
            for pending in metadata_order
                .iter()
                .skip(ordinal)
                .take(metadata_total.saturating_sub(ordinal))
            {
                collected[pending.index].metadata_skip_reason =
                    Some(ScanSkipReason::AggregateTransferBudget);
            }
            break;
        }
        let fair_share_limit = budget
            .max_apk_transfer_bytes
            .checked_div(metadata_total.max(1))
            .unwrap_or_default();
        let package_id = collected[index].application.package_id.clone();
        collected[index].metadata_skip_reason = None;
        metadata_size_estimates += 1;
        let estimate = source.estimate_metadata_transfer_bytes(
            user_id,
            &package_id,
            "en-US",
            &scan_cancellation,
        );
        let estimated_bytes = match estimate {
            Ok(estimated_bytes) if estimated_bytes > fair_share_limit => {
                let error = DeviceError::new(DeviceErrorCode::ApkLimitExceeded)
                    .with_output_details(
                        crate::device::DeviceOperationKind::EstimateApkSize,
                        estimated_bytes,
                        fair_share_limit,
                        crate::device::DeviceOutputStream::Stdout,
                    );
                collected[index].metadata_state = ScanSectionState::Skipped;
                collected[index].metadata_skip_reason =
                    Some(ScanSkipReason::PerApplicationTransferBudget);
                collected[index].metadata_error = Some(error.code);
                collected[index].metadata_diagnostic =
                    Some(error.with_stage(DeviceOperationStage::ScanMetadataInspection));
                metadata_deferred_for_transfer_budget += 1;
                completion = ScanCompletion::Partial;
                completed += 1;
                let current = build_application_result(&collected[index]);
                on_progress(ScanProgress {
                    device_id,
                    session_revision,
                    user_id,
                    strategy,
                    stage: ScanStage::MetadataInspection,
                    completed,
                    total: metadata_total,
                    current_package_id: Some(package_id.clone()),
                    newly_observed_findings: current
                        .findings
                        .into_iter()
                        .map(|item| (package_id.clone(), item))
                        .collect(),
                    apk_transfer_bytes: transfer_bytes,
                });
                continue;
            }
            Ok(estimated_bytes) => estimated_bytes,
            Err(error) if is_stale_error(error.code) => {
                return Err(error.with_stage(DeviceOperationStage::ScanMetadataInspection));
            }
            Err(error) if error.code == DeviceErrorCode::Cancelled => {
                collected[index].metadata_state = ScanSectionState::Cancelled;
                collected[index].metadata_error = Some(error.code);
                collected[index].metadata_diagnostic =
                    Some(error.with_stage(DeviceOperationStage::ScanMetadataInspection));
                completion = if scan_cancellation.is_timed_out() {
                    ScanCompletion::Partial
                } else {
                    ScanCompletion::Cancelled
                };
                break;
            }
            Err(error) => {
                collected[index].metadata_state = ScanSectionState::Failed;
                collected[index].metadata_error = Some(error.code);
                collected[index].metadata_diagnostic =
                    Some(error.with_stage(DeviceOperationStage::ScanMetadataInspection));
                completion = ScanCompletion::Partial;
                completed += 1;
                let current = build_application_result(&collected[index]);
                on_progress(ScanProgress {
                    device_id,
                    session_revision,
                    user_id,
                    strategy,
                    stage: ScanStage::MetadataInspection,
                    completed,
                    total: metadata_total,
                    current_package_id: Some(package_id.clone()),
                    newly_observed_findings: current
                        .findings
                        .into_iter()
                        .map(|item| (package_id.clone(), item))
                        .collect(),
                    apk_transfer_bytes: transfer_bytes,
                });
                continue;
            }
        };
        // Streaming readers consume one sentinel byte to distinguish an
        // exact-limit response from a truncated one. Reserve that byte inside
        // the aggregate allowance instead of letting each failed request
        // exceed the scan budget by one.
        let request_transfer_limit = remaining.min(fair_share_limit).saturating_sub(1);
        if estimated_bytes > request_transfer_limit {
            let error = DeviceError::new(DeviceErrorCode::ApkLimitExceeded).with_output_details(
                crate::device::DeviceOperationKind::EstimateApkSize,
                estimated_bytes,
                request_transfer_limit,
                crate::device::DeviceOutputStream::Stdout,
            );
            collected[index].metadata_state = ScanSectionState::Skipped;
            collected[index].metadata_skip_reason = Some(ScanSkipReason::AggregateTransferBudget);
            collected[index].metadata_error = Some(error.code);
            collected[index].metadata_diagnostic =
                Some(error.with_stage(DeviceOperationStage::ScanMetadataInspection));
            metadata_deferred_for_transfer_budget += 1;
            completion = ScanCompletion::Partial;
            completed += 1;
            let current = build_application_result(&collected[index]);
            on_progress(ScanProgress {
                device_id,
                session_revision,
                user_id,
                strategy,
                stage: ScanStage::MetadataInspection,
                completed,
                total: metadata_total,
                current_package_id: Some(package_id.clone()),
                newly_observed_findings: current
                    .findings
                    .into_iter()
                    .map(|item| (package_id.clone(), item))
                    .collect(),
                apk_transfer_bytes: transfer_bytes,
            });
            continue;
        }
        if request_transfer_limit == 0 {
            completion = ScanCompletion::Partial;
            for pending in metadata_order
                .iter()
                .skip(ordinal)
                .take(metadata_total.saturating_sub(ordinal))
            {
                collected[pending.index].metadata_skip_reason =
                    Some(ScanSkipReason::AggregateTransferBudget);
            }
            break;
        }
        match metadata_reason {
            MetadataSelectionReason::Triage => metadata_triage_count += 1,
            MetadataSelectionReason::CoverageSample => metadata_coverage_sample_count += 1,
        }
        on_progress(progress_for(
            progress_identity,
            ScanStage::MetadataInspection,
            completed,
            metadata_total,
            Some(package_id.clone()),
            transfer_bytes,
        ));
        metadata_count += 1;
        let metadata_result = source.read_metadata_with_budget(
            user_id,
            &package_id,
            "en-US",
            request_transfer_limit,
            budget.max_staging_bytes,
            &scan_cancellation,
        );
        let metadata_result = metadata_result.and_then(|metadata| {
            if metadata.transferred_bytes > request_transfer_limit
                || metadata.peak_staging_bytes > budget.max_staging_bytes
            {
                Err(DeviceError::new(DeviceErrorCode::ApkLimitExceeded)
                    .with_output_details(
                        crate::device::DeviceOperationKind::ReadApk,
                        metadata.transferred_bytes.max(metadata.peak_staging_bytes),
                        request_transfer_limit.max(budget.max_staging_bytes),
                        crate::device::DeviceOutputStream::Stdout,
                    )
                    .with_transfer_details(metadata.transferred_bytes, metadata.peak_staging_bytes))
            } else {
                Ok(metadata)
            }
        });
        match metadata_result {
            Ok(metadata) => {
                validate_metadata_binding(
                    &metadata,
                    device_id,
                    session_revision,
                    user_id,
                    &package_id,
                )
                .map_err(|error| error.with_stage(DeviceOperationStage::ScanMetadataInspection))?;
                transfer_bytes = transfer_bytes.saturating_add(metadata.transferred_bytes);
                peak_staging_bytes = peak_staging_bytes.max(metadata.peak_staging_bytes);
                collected[index].metadata_state = if metadata.warnings.is_empty() {
                    ScanSectionState::Available
                } else {
                    ScanSectionState::Partial
                };
                collected[index].metadata = Some(metadata);
            }
            Err(error) if is_stale_error(error.code) => {
                return Err(error.with_stage(DeviceOperationStage::ScanMetadataInspection));
            }
            Err(error) if error.code == DeviceErrorCode::Cancelled => {
                collected[index].metadata_state = ScanSectionState::Cancelled;
                collected[index].metadata_error = Some(error.code);
                collected[index].metadata_diagnostic =
                    Some(error.with_stage(DeviceOperationStage::ScanMetadataInspection));
                completion = if scan_cancellation.is_timed_out() {
                    ScanCompletion::Partial
                } else {
                    ScanCompletion::Cancelled
                };
                break;
            }
            Err(error) if error.code == DeviceErrorCode::TimedOut => {
                collected[index].metadata_state = ScanSectionState::Failed;
                collected[index].metadata_error = Some(error.code);
                collected[index].metadata_diagnostic =
                    Some(error.with_stage(DeviceOperationStage::ScanMetadataInspection));
                completion = ScanCompletion::Partial;
                if scan_cancellation.is_timed_out() {
                    for pending in metadata_order
                        .iter()
                        .skip(ordinal + 1)
                        .take(metadata_total.saturating_sub(ordinal + 1))
                    {
                        collected[pending.index].metadata_skip_reason =
                            Some(ScanSkipReason::TimeBudget);
                    }
                    break;
                }
            }
            Err(error) if error.code == DeviceErrorCode::ApkLimitExceeded => {
                account_failed_transfer(error, &mut transfer_bytes, &mut peak_staging_bytes);
                collected[index].metadata_state = ScanSectionState::Failed;
                collected[index].metadata_error = Some(error.code);
                collected[index].metadata_diagnostic =
                    Some(error.with_stage(DeviceOperationStage::ScanMetadataInspection));
                completion = ScanCompletion::Partial;
                if transfer_bytes >= budget.max_apk_transfer_bytes {
                    for pending in metadata_order
                        .iter()
                        .skip(ordinal + 1)
                        .take(metadata_total.saturating_sub(ordinal + 1))
                    {
                        collected[pending.index].metadata_skip_reason =
                            Some(ScanSkipReason::AggregateTransferBudget);
                    }
                    break;
                }
            }
            Err(error) => {
                account_failed_transfer(error, &mut transfer_bytes, &mut peak_staging_bytes);
                collected[index].metadata_state = ScanSectionState::Failed;
                collected[index].metadata_error = Some(error.code);
                collected[index].metadata_diagnostic =
                    Some(error.with_stage(DeviceOperationStage::ScanMetadataInspection));
                completion = ScanCompletion::Partial;
            }
        }
        completed += 1;
        let current = build_application_result(&collected[index]);
        on_progress(ScanProgress {
            device_id,
            session_revision,
            user_id,
            strategy,
            stage: ScanStage::MetadataInspection,
            completed,
            total: metadata_total,
            current_package_id: Some(package_id.clone()),
            newly_observed_findings: current
                .findings
                .into_iter()
                .map(|item| (package_id.clone(), item))
                .collect(),
            apk_transfer_bytes: transfer_bytes,
        });
    }

    if !cancellation.is_cancelled() {
        let validation_cancellation = cancellation.with_timeout(Duration::from_secs(15));
        source
            .validate_session(
                device_id,
                session_revision,
                user_id,
                &validation_cancellation,
            )
            .map_err(|error| error.with_stage(DeviceOperationStage::ScanSessionValidation))?;
    }
    let results: Vec<_> = collected.iter().map(build_application_result).collect();
    let mut findings: Vec<_> = results
        .iter()
        .flat_map(|result| {
            result
                .findings
                .iter()
                .cloned()
                .map(|finding| (result.package_id.clone(), finding))
        })
        .collect();
    findings.sort_by(|left, right| (&left.0, left.1.rule_id).cmp(&(&right.0, right.1.rule_id)));

    let partial_applications = collected
        .iter()
        .filter(|item| {
            item.metadata_state == ScanSectionState::Partial
                || item.permission_state == ScanSectionState::Partial
        })
        .count();
    let failed_sections = collected
        .iter()
        .map(|item| {
            usize::from(item.metadata_state == ScanSectionState::Failed)
                + usize::from(item.permission_state == ScanSectionState::Failed)
        })
        .sum();
    let skipped_sections = collected
        .iter()
        .map(|item| {
            usize::from(item.metadata_state == ScanSectionState::Skipped)
                + usize::from(item.permission_state == ScanSectionState::Skipped)
        })
        .sum();
    let uninspected_applications = collected
        .iter()
        .filter(|item| {
            item.metadata_state == ScanSectionState::Skipped
                && item.permission_state == ScanSectionState::Skipped
        })
        .count();
    if completion == ScanCompletion::Complete
        && (partial_applications > 0
            || failed_sections > 0
            || skipped_sections > 0
            || !inventory_is_complete)
    {
        completion = ScanCompletion::Partial;
    }
    on_progress(ScanProgress {
        device_id,
        session_revision,
        user_id,
        strategy,
        stage: ScanStage::Finalizing,
        completed: total,
        total,
        current_package_id: None,
        newly_observed_findings: Vec::new(),
        apk_transfer_bytes: transfer_bytes,
    });
    Ok(ScanReport {
        device_id,
        session_revision,
        user_id,
        strategy,
        completion,
        coverage: ScanCoverage {
            inventory_complete: inventory_is_complete,
            total_applications: total,
            permission_inspected: permission_count,
            metadata_inspected: metadata_count,
            metadata_size_estimates,
            metadata_deferred_for_transfer_budget,
            metadata_triage_inspected: metadata_triage_count,
            metadata_coverage_sampled: metadata_coverage_sample_count,
            partial_applications,
            failed_sections,
            skipped_sections,
            uninspected_applications,
            apk_transfer_bytes: transfer_bytes,
            peak_staging_bytes,
            max_concurrent_operations: budget.max_concurrent_operations,
            elapsed_milliseconds: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
            budget,
        },
        applications: results,
        findings,
        generated_at_unix_ms: observed_at,
    })
}

fn permission_candidates(
    apps: &[ApplicationScanEvidence],
    strategy: ScanStrategy,
    rotation_seed: u64,
) -> Vec<usize> {
    let observed_at = unix_milliseconds();
    let mut indices: Vec<_> = apps.iter().enumerate().filter_map(|(index, app)| {
        let shell_installed = matches!(&app.application.installer_package, Observation::Available(value) if value == "com.android.shell");
        let candidate = match strategy {
            ScanStrategy::Quick => false,
            ScanStrategy::Smart => {
                shell_installed || matches!(app.application.kind, ApplicationKind::ThirdParty | ApplicationKind::UpdatedSystem)
            }
            ScanStrategy::Deep => true,
        };
        let recent_install = matches!(
            &app.application.first_install_time,
            Observation::Available(timestamp) if is_recent_install(timestamp, observed_at)
        );
        // This is inspection scheduling only, not a threat score. Explicit
        // shell/recent-install metadata gets earlier inspection within the
        // same fixed budget; app kind is only a stable tie-breaker.
        let inspection_order = match (shell_installed, recent_install) {
            (true, true) => 0u8,
            (true, false) => 1,
            (false, true) => 2,
            (false, false) => 3,
        };
        candidate.then_some((
            index,
            inspection_order,
            kind_order(app.application.kind),
            app.application.package_id.as_str(),
        ))
    }).collect();
    indices.sort_by(|left, right| (left.1, left.2, left.3).cmp(&(right.1, right.2, right.3)));
    let mut rotated = Vec::with_capacity(indices.len());
    for priority in 0..=3 {
        let mut group: Vec<_> = indices
            .iter()
            .filter(|candidate| candidate.1 == priority)
            .map(|candidate| candidate.0)
            .collect();
        rotate_candidates(&mut group, rotation_seed.wrapping_add(u64::from(priority)));
        rotated.extend(group);
    }
    rotated
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MetadataSelectionReason {
    Triage,
    CoverageSample,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MetadataCandidate {
    index: usize,
    reason: MetadataSelectionReason,
}

fn metadata_candidates(
    apps: &[ApplicationScanEvidence],
    strategy: ScanStrategy,
    rotation_seed: u64,
) -> Vec<MetadataCandidate> {
    let metadata_budget = strategy.budgets().max_metadata_inspections;
    if metadata_budget == 0 {
        return Vec::new();
    }
    let mut selected: Vec<_> = apps
        .iter()
        .enumerate()
        .filter_map(|(index, app)| {
            let permissions = app.permissions.as_ref()?;
            let normalized = normalize_evidence(
                &CollectedApplicationEvidence {
                    application: app.application.clone(),
                    metadata: None,
                    metadata_state: app.metadata_state,
                    permissions: Some(permissions.clone()),
                    permission_state: app.permission_state,
                },
                0,
            );
            let access_pair = normalized.active_access.len() >= 2;
            let capability_combo = normalized.sensitive_granted_permission
                && (normalized.active_overlay || normalized.active_accessibility);
            let candidate = capability_combo || access_pair;
            candidate.then_some((
                index,
                !capability_combo,
                kind_order(app.application.kind),
                app.application.package_id.as_str(),
            ))
        })
        .collect();
    selected.sort_by(|left, right| (left.1, left.2, left.3).cmp(&(right.1, right.2, right.3)));
    let mut triage = Vec::new();
    for lower_priority in [false, true] {
        for kind in [
            ApplicationKind::ThirdParty,
            ApplicationKind::UpdatedSystem,
            ApplicationKind::System,
            ApplicationKind::Unknown,
        ] {
            let mut group: Vec<_> = selected
                .iter()
                .filter(|candidate| {
                    candidate.1 == lower_priority && apps[candidate.0].application.kind == kind
                })
                .map(|candidate| candidate.0)
                .collect();
            group.sort_by(|left, right| {
                apps[*left]
                    .application
                    .package_id
                    .cmp(&apps[*right].application.package_id)
            });
            rotate_candidates(
                &mut group,
                rotation_seed
                    .wrapping_add(0x9e37_79b9_7f4a_7c15)
                    .wrapping_add(u64::from(lower_priority))
                    .wrapping_add(u64::from(kind_order(kind))),
            );
            triage.extend(group);
        }
    }

    // Half of the existing metadata quota is reserved for a rotating inventory
    // sample. That lane is independent of permission observations, so an app
    // cannot be excluded from label/icon checks merely for lacking a triage
    // combination. Unused triage capacity flows back to the same sample lane.
    let sample_quota = match strategy {
        ScanStrategy::Quick => 0,
        ScanStrategy::Smart | ScanStrategy::Deep => metadata_budget / 2,
    };
    let triage_quota = metadata_budget.saturating_sub(sample_quota);
    let mut result: Vec<_> = triage
        .iter()
        .take(triage_quota)
        .copied()
        .map(|index| MetadataCandidate {
            index,
            reason: MetadataSelectionReason::Triage,
        })
        .collect();

    let mut sample = Vec::with_capacity(apps.len().saturating_sub(result.len()));
    for kind in [
        ApplicationKind::ThirdParty,
        ApplicationKind::UpdatedSystem,
        ApplicationKind::System,
        ApplicationKind::Unknown,
    ] {
        let mut group: Vec<_> = apps
            .iter()
            .enumerate()
            .filter(|(_, app)| app.application.kind == kind)
            .map(|(index, _)| index)
            .collect();
        group.sort_by(|left, right| {
            apps[*left]
                .application
                .package_id
                .cmp(&apps[*right].application.package_id)
        });
        rotate_candidates(
            &mut group,
            rotation_seed.wrapping_add(0x517c_c1b7_2722_0a95 ^ u64::from(kind_order(kind))),
        );
        sample.extend(group);
    }

    let sample_target = result
        .len()
        .saturating_add(sample_quota)
        .min(metadata_budget);
    append_sample_candidates(&mut result, &sample, sample_target);
    if result.len() < metadata_budget {
        append_sample_candidates(&mut result, &sample, metadata_budget);
    }
    if result.len() < metadata_budget {
        for index in triage {
            if result.len() >= metadata_budget {
                break;
            }
            if !result.iter().any(|candidate| candidate.index == index) {
                result.push(MetadataCandidate {
                    index,
                    reason: MetadataSelectionReason::Triage,
                });
            }
        }
    }
    result
}

fn append_sample_candidates(result: &mut Vec<MetadataCandidate>, sample: &[usize], limit: usize) {
    for index in sample.iter().copied() {
        if result.len() >= limit {
            break;
        }
        if result.iter().any(|candidate| candidate.index == index) {
            continue;
        }
        result.push(MetadataCandidate {
            index,
            reason: MetadataSelectionReason::CoverageSample,
        });
    }
}

fn rotate_candidates(indices: &mut [usize], rotation_seed: u64) {
    let length = indices.len();
    if length > 1 {
        indices.rotate_left((rotation_seed % length as u64) as usize);
    }
}

fn kind_order(kind: ApplicationKind) -> u8 {
    match kind {
        ApplicationKind::ThirdParty => 0,
        ApplicationKind::UpdatedSystem => 1,
        ApplicationKind::System => 2,
        ApplicationKind::Unknown => 3,
    }
}

#[derive(Clone, Copy)]
struct ScanProgressIdentity {
    device_id: DeviceId,
    session_revision: u64,
    user_id: AndroidUserId,
    strategy: ScanStrategy,
}

fn progress_for(
    identity: ScanProgressIdentity,
    stage: ScanStage,
    completed: usize,
    total: usize,
    package_id: Option<String>,
    transfer_bytes: usize,
) -> ScanProgress {
    ScanProgress {
        device_id: identity.device_id,
        session_revision: identity.session_revision,
        user_id: identity.user_id,
        strategy: identity.strategy,
        stage,
        completed,
        total,
        current_package_id: package_id,
        newly_observed_findings: Vec::new(),
        apk_transfer_bytes: transfer_bytes,
    }
}

fn validate_report_binding(
    report: &ApplicationPermissionReport,
    device_id: DeviceId,
    session_revision: u64,
    user_id: AndroidUserId,
    package_id: &str,
) -> Result<(), DeviceError> {
    if report.device_id != device_id
        || report.session_revision != session_revision
        || report.user_id != user_id
        || report.package_id != package_id
    {
        Err(DeviceError::new(DeviceErrorCode::SelectionExpired))
    } else {
        Ok(())
    }
}

fn validate_metadata_binding(
    metadata: &ApplicationApkMetadata,
    device_id: DeviceId,
    session_revision: u64,
    user_id: AndroidUserId,
    package_id: &str,
) -> Result<(), DeviceError> {
    if metadata.device_id != device_id
        || metadata.session_revision != session_revision
        || metadata.user_id != user_id
        || metadata.package_id != package_id
    {
        Err(DeviceError::new(DeviceErrorCode::SelectionExpired))
    } else {
        Ok(())
    }
}

fn is_stale_error(code: DeviceErrorCode) -> bool {
    matches!(
        code,
        DeviceErrorCode::SelectionExpired
            | DeviceErrorCode::NoSuchDevice
            | DeviceErrorCode::DeviceNotReady
            | DeviceErrorCode::UserNotAvailable
    )
}

fn account_failed_transfer(
    error: DeviceError,
    transfer_bytes: &mut usize,
    peak_staging_bytes: &mut usize,
) {
    let is_apk_read = error.operation == Some(crate::device::DeviceOperationKind::ReadApk);
    if let Some(observed) = error
        .transfer_bytes
        .or_else(|| is_apk_read.then_some(error.observed_bytes).flatten())
    {
        *transfer_bytes = (*transfer_bytes).saturating_add(observed);
    }
    if let Some(staging) = error
        .peak_staging_bytes
        .or_else(|| is_apk_read.then_some(error.limit_bytes).flatten())
    {
        *peak_staging_bytes = (*peak_staging_bytes).max(staging);
    }
}

fn component_belongs_to_package(component: &str, package_id: &str) -> bool {
    component
        .split('/')
        .next()
        .is_some_and(|owner| owner == package_id)
}

fn observation_text<T: std::fmt::Debug>(observation: &Observation<T>) -> String {
    match observation {
        Observation::Available(value) => format!("available:{value:?}"),
        Observation::Unavailable => "unavailable".to_owned(),
        Observation::Unsupported => "unsupported".to_owned(),
        Observation::Unknown => "unknown".to_owned(),
    }
}

fn string_observation_text(observation: &Observation<String>) -> String {
    match observation {
        Observation::Available(value) => {
            let bounded: String = value
                .chars()
                .filter(|character| !character.is_control())
                .take(160)
                .collect();
            format!("available:{bounded}")
        }
        Observation::Unavailable => "unavailable".to_owned(),
        Observation::Unsupported => "unsupported".to_owned(),
        Observation::Unknown => "unknown".to_owned(),
    }
}

fn is_recent_install(timestamp: &str, observed_at_unix_ms: u64) -> bool {
    let Some(install_day) = android_calendar_day(timestamp) else {
        return false;
    };
    let current_day = (observed_at_unix_ms / 86_400_000) as i64;
    let age_days = current_day - install_day;
    // Leave two days of margin for device/host timezone differences.
    // PackageManager timestamps have no explicit zone in the legacy shell
    // output; allow two calendar days of timezone skew around the 28-day
    // scheduling window while still rejecting clearly old/future dates.
    (-2..=28).contains(&age_days)
}

fn android_calendar_day(timestamp: &str) -> Option<i64> {
    let date = timestamp.get(..10)?;
    let mut parts = date.split('-');
    let year = parts.next()?.parse::<i64>().ok()?;
    let month = parts.next()?.parse::<i64>().ok()?;
    let day = parts.next()?.parse::<i64>().ok()?;
    if parts.next().is_some() || !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let leap_year = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_days = match month {
        2 if leap_year => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if !(1..=month_days).contains(&day) {
        return None;
    }
    Some(days_from_civil(year, month, day))
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let adjusted_year = year - i64::from(month <= 2);
    let era = adjusted_year.div_euclid(400);
    let year_of_era = adjusted_year - era * 400;
    let adjusted_month = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * adjusted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn unix_milliseconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        application::{
            ApplicationIconMetadata, ApplicationLabelState, ApplicationManifestMetadata,
            ApplicationMetadataWarning, LauncherVisibility, LocalizedApplicationLabel, Observation,
        },
        permission::{
            ApplicationPermission, PermissionEvidence, PermissionGrantState,
            PermissionRequestState, SpecialAccessObservation,
        },
    };
    use std::{
        collections::HashMap,
        sync::{
            Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering, Ordering as AtomicOrdering},
        },
    };

    fn base_app() -> InstalledApplication {
        InstalledApplication {
            package_id: "org.example.reader".to_owned(),
            version_name: Observation::Available("1".to_owned()),
            version_code: Observation::Available(1),
            uid: Observation::Available(10001),
            kind: ApplicationKind::ThirdParty,
            enabled_state: crate::application::ApplicationEnabledState::Enabled,
            installer_package: Observation::Available("com.android.vending".to_owned()),
            first_install_time: Observation::Available("2026-01-01 00:00:00".to_owned()),
            last_update_time: Observation::Available("2026-02-01 00:00:00".to_owned()),
            launcher_visibility: LauncherVisibility::Visible,
        }
    }

    fn metadata(
        label: ApplicationLabelState,
        icon: ApplicationIconState,
    ) -> ApplicationApkMetadata {
        ApplicationApkMetadata {
            device_id: DeviceId::from_raw(1),
            session_revision: 2,
            user_id: AndroidUserId::from_raw(0),
            package_id: "org.example.reader".to_owned(),
            transferred_bytes: 100,
            peak_staging_bytes: 100,
            selected_locale: "en".to_owned(),
            labels: vec![LocalizedApplicationLabel {
                locale: "en".to_owned(),
                state: label,
                value: None,
            }],
            icon: ApplicationIconMetadata {
                state: icon,
                adaptive: false,
                data_url: None,
            },
            manifest: ApplicationManifestMetadata {
                package_id: Observation::Available("org.example.reader".to_owned()),
                version_name: Observation::Available("1".to_owned()),
                version_code: Observation::Available(1),
                minimum_sdk: Observation::Unavailable,
                target_sdk: Observation::Available(33),
                split_names: vec![],
            },
            signing_certificates: Observation::Unknown,
            warnings: Vec::<ApplicationMetadataWarning>::new(),
        }
    }

    fn report(
        sensitive_grant: bool,
        overlay: bool,
        accessibility: bool,
        admin: bool,
    ) -> ApplicationPermissionReport {
        let make_access = |kind, enabled, component| SpecialAccessObservation {
            kind,
            declared: Observation::Available(true),
            state: Observation::Available(if enabled {
                SpecialAccessState::Enabled
            } else {
                SpecialAccessState::NotEnabled
            }),
            app_op: Observation::Unknown,
            declared_components: Observation::Available(vec![]),
            active_components: if component && enabled {
                Observation::Available(vec!["org.example.reader/.Service".to_owned()])
            } else {
                Observation::Available(vec![])
            },
            evidence: Vec::<PermissionEvidence>::new(),
        };
        ApplicationPermissionReport {
            device_id: DeviceId::from_raw(1),
            session_revision: 2,
            user_id: AndroidUserId::from_raw(0),
            package_id: "org.example.reader".to_owned(),
            permissions: Observation::Available(vec![ApplicationPermission {
                identifier: "android.permission.READ_SMS".to_owned(),
                request_state: if sensitive_grant {
                    PermissionRequestState::Requested
                } else {
                    PermissionRequestState::NotRequested
                },
                grant_state: if sensitive_grant {
                    PermissionGrantState::Granted
                } else {
                    PermissionGrantState::Denied
                },
                evidence: vec![],
            }]),
            app_ops: Observation::Available(vec![]),
            special_access: vec![
                make_access(SpecialAccessKind::Overlay, overlay, false),
                make_access(SpecialAccessKind::Accessibility, accessibility, true),
                make_access(SpecialAccessKind::DeviceAdministrator, admin, true),
            ],
            completeness: PermissionReportCompleteness::Complete,
            issues: vec![],
            diagnostics: vec![],
            limitations: vec![],
        }
    }

    fn normalized(
        metadata: Option<ApplicationApkMetadata>,
        report: Option<ApplicationPermissionReport>,
    ) -> NormalizedApplicationEvidence {
        normalized_at(metadata, report, 1234)
    }

    fn normalized_at(
        metadata: Option<ApplicationApkMetadata>,
        report: Option<ApplicationPermissionReport>,
        observed_at_unix_ms: u64,
    ) -> NormalizedApplicationEvidence {
        normalize_evidence(
            &CollectedApplicationEvidence {
                application: base_app(),
                metadata_state: if metadata.is_some() {
                    ScanSectionState::Available
                } else {
                    ScanSectionState::Skipped
                },
                metadata,
                permission_state: if report.is_some() {
                    ScanSectionState::Available
                } else {
                    ScanSectionState::Skipped
                },
                permissions: report,
            },
            observed_at_unix_ms,
        )
    }

    #[test]
    fn ordinary_third_party_and_system_apps_do_not_raise_findings_from_identity_or_launcher_alone()
    {
        let mut normal = normalized(
            Some(metadata(
                ApplicationLabelState::Available,
                ApplicationIconState::Available,
            )),
            Some(report(false, false, false, false)),
        );
        normal.application_kind = ApplicationKind::System;
        normal
            .facts
            .iter_mut()
            .find(|fact| fact.code == EvidenceCode::ApplicationKind)
            .unwrap()
            .value = "System".to_owned();
        assert!(detect_findings(&normal).is_empty());
        let mut no_launcher = normal.clone();
        no_launcher
            .facts
            .iter_mut()
            .find(|fact| fact.code == EvidenceCode::LauncherVisibility)
            .unwrap()
            .value = "NotVisible".to_owned();
        assert!(detect_findings(&no_launcher).is_empty());
    }

    #[test]
    fn confirmed_blank_label_and_confirmed_missing_icon_are_review_observations_not_malware_verdicts()
     {
        let blank = normalized(
            Some(metadata(
                ApplicationLabelState::WhitespaceOnly,
                ApplicationIconState::Available,
            )),
            None,
        );
        let icon = normalized(
            Some(metadata(
                ApplicationLabelState::Available,
                ApplicationIconState::Missing,
            )),
            None,
        );
        for evidence in [&blank, &icon] {
            let findings = detect_findings(evidence);
            assert_eq!(findings.len(), 1);
            assert_eq!(findings[0].rule_id, RULE_INCOMPLETE_APPLICATION_IDENTITY);
            assert_eq!(findings[0].concern, ConcernLevel::ReviewSuggested);
            assert_eq!(
                findings[0].interpretation,
                FindingInterpretation::ConfirmedObservation
            );
            assert_eq!(
                classify_application(
                    &findings,
                    evidence.metadata_state,
                    evidence.permission_state,
                ),
                ApplicationClassification::ReviewSuggested
            );
        }
    }

    #[test]
    fn missing_launcher_activity_sensitive_permission_and_background_kind_alone_remain_neutral() {
        let mut app = base_app();
        app.launcher_visibility = LauncherVisibility::NotVisible;
        let evidence = normalize_evidence(
            &CollectedApplicationEvidence {
                application: app,
                metadata: None,
                metadata_state: ScanSectionState::Skipped,
                permissions: Some(report(true, false, false, false)),
                permission_state: ScanSectionState::Available,
            },
            1234,
        );
        assert!(detect_findings(&evidence).is_empty());
    }

    #[test]
    fn confirmed_blank_and_absent_icon_plus_package_scoped_active_access_suggest_review() {
        let evidence = normalized(
            Some(metadata(
                ApplicationLabelState::Blank,
                ApplicationIconState::FullyTransparent,
            )),
            Some(report(false, false, true, false)),
        );
        let findings = detect_findings(&evidence);
        assert_eq!(findings.len(), 2);
        assert!(
            findings
                .iter()
                .any(|finding| finding.rule_id == RULE_INCOMPLETE_APPLICATION_IDENTITY)
        );
        assert!(
            findings
                .iter()
                .any(|finding| finding.rule_id == RULE_BLANK_LABEL_AND_ICON_ACCESS)
        );
        let combined = findings
            .iter()
            .find(|finding| finding.rule_id == RULE_BLANK_LABEL_AND_ICON_ACCESS)
            .unwrap();
        assert_eq!(combined.concern, ConcernLevel::ReviewSuggested);
        assert_eq!(
            combined.interpretation,
            FindingInterpretation::InferredConcern
        );
        assert_eq!(detect_findings(&evidence), findings);
    }

    #[test]
    fn sensitive_grant_with_overlay_and_accessibility_is_elevated() {
        let evidence = normalized(None, Some(report(true, true, true, false)));
        let findings = detect_findings(&evidence);
        assert_eq!(
            findings.iter().map(|item| item.rule_id).collect::<Vec<_>>(),
            vec![RULE_SENSITIVE_CAPABILITY_AND_ACCESS]
        );
        assert_eq!(findings[0].concern, ConcernLevel::ElevatedConcern);
    }

    #[test]
    fn concealment_and_active_accessibility_plus_admin_are_high_concern() {
        let evidence = normalized(
            Some(metadata(
                ApplicationLabelState::Blank,
                ApplicationIconState::Missing,
            )),
            Some(report(false, false, true, true)),
        );
        let findings = detect_findings(&evidence);
        assert!(
            findings
                .iter()
                .any(|item| item.rule_id == RULE_MULTIPLE_HIGH_IMPACT_ACCESS)
        );
        assert_eq!(
            classify_application(
                &findings,
                ScanSectionState::Available,
                ScanSectionState::Available
            ),
            ApplicationClassification::HighConcern
        );
    }

    #[test]
    fn chrome_framework_icon_unavailability_does_not_become_confirmed_absence() {
        let mut chrome = metadata(
            ApplicationLabelState::Available,
            ApplicationIconState::Unavailable,
        );
        chrome.warnings.push(ApplicationMetadataWarning {
            code: crate::application::ApplicationMetadataWarningCode::IconFrameworkResourceUnavailable,
            observed: None, limit: None,
        });
        let evidence = normalized(Some(chrome), Some(report(false, false, true, false)));
        assert!(
            !detect_findings(&evidence)
                .iter()
                .any(
                    |finding| finding.rule_id == RULE_BLANK_LABEL_AND_ICON_ACCESS
                        || finding.rule_id == RULE_MULTIPLE_HIGH_IMPACT_ACCESS
                )
        );
    }

    #[test]
    fn failed_metadata_extraction_does_not_turn_parser_defaults_into_missing_resources() {
        let evidence = normalize_evidence(
            &CollectedApplicationEvidence {
                application: base_app(),
                metadata: Some(metadata(
                    ApplicationLabelState::Blank,
                    ApplicationIconState::Missing,
                )),
                metadata_state: ScanSectionState::Failed,
                permissions: Some(report(false, false, true, false)),
                permission_state: ScanSectionState::Available,
            },
            1234,
        );
        assert!(!evidence.confirmed_blank_label);
        assert!(!evidence.confirmed_absent_icon);
        assert!(detect_findings(&evidence).is_empty());
        assert!(evidence.facts.iter().any(|fact| {
            fact.code == EvidenceCode::ApplicationIcon
                && fact.provenance.collection_state == EvidenceCollectionState::Failed
                && fact.provenance.reliability == EvidenceReliability::Direct
        }));
    }

    #[test]
    fn unsupported_permission_inspection_does_not_infer_denial_or_enabled_access() {
        let evidence = normalize_evidence(
            &CollectedApplicationEvidence {
                application: base_app(),
                metadata: None,
                metadata_state: ScanSectionState::Skipped,
                permissions: Some(report(true, true, true, true)),
                permission_state: ScanSectionState::Unsupported,
            },
            1234,
        );
        assert!(!evidence.sensitive_granted_permission);
        assert!(evidence.active_access.is_empty());
        assert!(detect_findings(&evidence).is_empty());
        assert_eq!(
            classify_application(&[], evidence.metadata_state, evidence.permission_state,),
            ApplicationClassification::InsufficientEvidence
        );
    }

    #[test]
    fn partial_permission_reports_keep_direct_granted_evidence_but_do_not_infer_missing_grants() {
        let mut incomplete = report(true, true, true, false);
        incomplete.completeness = PermissionReportCompleteness::Partial;
        incomplete.permissions = Observation::Unknown;
        let evidence = normalized(None, Some(incomplete));
        assert!(!evidence.sensitive_granted_permission);
        assert!(detect_findings(&evidence).is_empty());
        assert_eq!(
            classify_application(&[], ScanSectionState::Skipped, ScanSectionState::Partial),
            ApplicationClassification::InsufficientEvidence
        );
    }

    #[test]
    fn special_service_component_must_belong_to_the_selected_package() {
        let mut wrong_owner = report(false, false, true, false);
        wrong_owner
            .special_access
            .iter_mut()
            .find(|access| access.kind == SpecialAccessKind::Accessibility)
            .unwrap()
            .active_components = Observation::Available(vec!["org.other/.Service".to_owned()]);
        let evidence = normalized(
            Some(metadata(
                ApplicationLabelState::Blank,
                ApplicationIconState::Missing,
            )),
            Some(wrong_owner),
        );
        let findings = detect_findings(&evidence);
        assert!(
            findings
                .iter()
                .any(|finding| finding.rule_id == RULE_INCOMPLETE_APPLICATION_IDENTITY)
        );
        assert!(!findings.iter().any(|finding| finding.rule_id
            == RULE_BLANK_LABEL_AND_ICON_ACCESS
            || finding.rule_id == RULE_MULTIPLE_HIGH_IMPACT_ACCESS));
    }

    #[test]
    fn configured_vpn_provider_is_not_misreported_as_an_active_tunnel() {
        let mut vpn_report = report(false, false, false, false);
        vpn_report.special_access.push(SpecialAccessObservation {
            kind: SpecialAccessKind::Vpn,
            declared: Observation::Available(true),
            state: Observation::Available(SpecialAccessState::Configured),
            app_op: Observation::Unknown,
            declared_components: Observation::Available(vec![]),
            active_components: Observation::Available(vec![
                "org.example.reader/.VpnService".to_owned(),
            ]),
            evidence: vec![],
        });
        let evidence = normalized(None, Some(vpn_report));
        assert!(!evidence.active_access.contains(&SpecialAccessKind::Vpn));
        assert!(detect_findings(&evidence).is_empty());
        assert!(evidence.facts.iter().any(|fact| {
            fact.code == EvidenceCode::SpecialAccess && fact.value == "Vpn:available:Configured"
        }));
    }

    #[test]
    fn conflicting_special_access_and_appop_evidence_does_not_count_as_enabled() {
        let mut conflicting = report(true, true, true, false);
        let overlay = conflicting
            .special_access
            .iter_mut()
            .find(|access| access.kind == SpecialAccessKind::Overlay)
            .unwrap();
        overlay.state = Observation::Available(SpecialAccessState::NotEnabled);
        overlay.app_op = Observation::Available(AppOpsMode::Allowed);
        let evidence = normalized(None, Some(conflicting));
        assert!(!evidence.active_overlay);
        assert!(
            evidence
                .facts
                .iter()
                .any(|fact| fact.code == EvidenceCode::SpecialAccess
                    && fact.provenance.reliability == EvidenceReliability::Conflicting)
        );
        assert!(detect_findings(&evidence).is_empty());

        let mut reverse_conflict = report(true, false, true, false);
        let accessibility = reverse_conflict
            .special_access
            .iter_mut()
            .find(|access| access.kind == SpecialAccessKind::Accessibility)
            .unwrap();
        accessibility.app_op = Observation::Available(AppOpsMode::Ignored);
        let reverse_evidence = normalized(None, Some(reverse_conflict));
        assert!(!reverse_evidence.active_accessibility);
        assert!(detect_findings(&reverse_evidence).is_empty());
    }

    #[test]
    fn installer_identity_is_context_and_never_an_unconditional_trust_or_threat_rule() {
        let mut app = base_app();
        app.installer_package = Observation::Available("com.android.shell".to_owned());
        let evidence = normalize_evidence(
            &CollectedApplicationEvidence {
                application: app,
                metadata: None,
                metadata_state: ScanSectionState::Skipped,
                permissions: None,
                permission_state: ScanSectionState::Skipped,
            },
            10,
        );
        assert!(detect_findings(&evidence).is_empty());
        assert!(
            evidence
                .facts
                .iter()
                .any(|fact| fact.code == EvidenceCode::InstallerPackage)
        );
    }

    #[test]
    fn recent_shell_install_with_grant_and_enabled_access_suggests_review_only_as_a_combination() {
        let observed_at = days_from_civil(2026, 12, 5) as u64 * 86_400_000;
        let mut app = base_app();
        app.installer_package = Observation::Available("com.android.shell".to_owned());
        app.first_install_time = Observation::Available("2026-12-04 10:00:00".to_owned());
        let evidence = normalize_evidence(
            &CollectedApplicationEvidence {
                application: app.clone(),
                metadata: None,
                metadata_state: ScanSectionState::Skipped,
                permissions: Some(report(true, false, true, false)),
                permission_state: ScanSectionState::Available,
            },
            observed_at,
        );
        let source_rule = detect_findings(&evidence)
            .into_iter()
            .find(|finding| finding.rule_id == RULE_RECENT_SHELL_INSTALL_WITH_ACCESS)
            .expect("the combined observations should suggest manual review");
        assert_eq!(source_rule.concern, ConcernLevel::ReviewSuggested);
        assert_eq!(
            source_rule.interpretation,
            FindingInterpretation::InferredConcern
        );

        app.first_install_time = Observation::Available("2020-01-01 00:00:00".to_owned());
        let old_install = normalize_evidence(
            &CollectedApplicationEvidence {
                application: app,
                metadata: None,
                metadata_state: ScanSectionState::Skipped,
                permissions: Some(report(true, false, true, false)),
                permission_state: ScanSectionState::Available,
            },
            observed_at,
        );
        assert!(
            !detect_findings(&old_install)
                .iter()
                .any(|finding| finding.rule_id == RULE_RECENT_SHELL_INSTALL_WITH_ACCESS)
        );
    }

    #[test]
    fn invalid_install_timestamp_is_retained_as_context_but_does_not_match_recent_rule() {
        let observed_at = days_from_civil(2026, 12, 5) as u64 * 86_400_000;
        let mut app = base_app();
        app.installer_package = Observation::Available("com.android.shell".to_owned());
        app.first_install_time = Observation::Available("not-a-date".to_owned());
        let evidence = normalize_evidence(
            &CollectedApplicationEvidence {
                application: app,
                metadata: None,
                metadata_state: ScanSectionState::Skipped,
                permissions: Some(report(false, false, false, false)),
                permission_state: ScanSectionState::Available,
            },
            observed_at,
        );
        assert!(detect_findings(&evidence).is_empty());
        assert!(evidence.facts.iter().any(|fact| {
            fact.code == EvidenceCode::FirstInstallTime && fact.value == "available:not-a-date"
        }));
    }

    #[test]
    fn strategy_budgets_are_explicit_sequential_and_smart_is_the_default() {
        assert_eq!(ScanStrategy::recommended_default(), ScanStrategy::Smart);
        assert_eq!(ScanStrategy::Quick.budgets().max_metadata_inspections, 0);
        assert_eq!(ScanStrategy::Quick.budgets().max_apk_transfer_bytes, 0);
        assert!(
            ScanStrategy::Smart.budgets().max_metadata_inspections
                < ScanStrategy::Deep.budgets().max_metadata_inspections
        );
        assert_eq!(ScanStrategy::Deep.budgets().max_concurrent_operations, 1);
    }

    struct FakeScanSource {
        inventory: ApplicationInventory,
        inventory_reads: Mutex<usize>,
        permission_calls: Mutex<usize>,
        metadata_limits: Mutex<Vec<usize>>,
        estimated_sizes: Mutex<HashMap<String, usize>>,
        estimate_calls: AtomicUsize,
        stale_on_validation: AtomicBool,
        cancel_after_first_permission: AtomicBool,
        metadata_limit_error: AtomicBool,
        metadata_over_budget: AtomicBool,
    }

    impl FakeScanSource {
        fn new(application_count: usize) -> Self {
            let applications = (0..application_count)
                .map(|index| {
                    let mut application = base_app();
                    application.package_id = format!("org.example.app{index:03}");
                    application
                })
                .collect();
            Self {
                inventory: ApplicationInventory {
                    device_id: DeviceId::from_raw(8),
                    session_revision: 4,
                    user: crate::application::AndroidUser {
                        id: AndroidUserId::from_raw(0),
                        kind: crate::application::AndroidUserKind::Primary,
                    },
                    applications,
                    completeness: crate::application::InventoryCompleteness::Complete,
                    issues: vec![],
                    diagnostics: vec![],
                },
                inventory_reads: Mutex::new(0),
                permission_calls: Mutex::new(0),
                metadata_limits: Mutex::new(Vec::new()),
                estimated_sizes: Mutex::new(HashMap::new()),
                estimate_calls: AtomicUsize::new(0),
                stale_on_validation: AtomicBool::new(false),
                cancel_after_first_permission: AtomicBool::new(false),
                metadata_limit_error: AtomicBool::new(false),
                metadata_over_budget: AtomicBool::new(false),
            }
        }
    }

    impl ScanDataSource for FakeScanSource {
        fn validate_selected_session(
            &self,
            expected_device_id: DeviceId,
            expected_session_revision: u64,
            cancellation: &CancellationToken,
        ) -> Result<(), DeviceError> {
            if cancellation.is_cancelled() {
                return Err(DeviceError::new(if cancellation.is_timed_out() {
                    DeviceErrorCode::TimedOut
                } else {
                    DeviceErrorCode::Cancelled
                }));
            }
            if expected_device_id != self.inventory.device_id
                || expected_session_revision != self.inventory.session_revision
            {
                return Err(DeviceError::new(DeviceErrorCode::SelectionExpired));
            }
            Ok(())
        }

        fn read_inventory(
            &self,
            _user_id: AndroidUserId,
            _cancellation: &CancellationToken,
        ) -> Result<ApplicationInventory, DeviceError> {
            *self.inventory_reads.lock().unwrap() += 1;
            Ok(self.inventory.clone())
        }

        fn read_permissions(
            &self,
            user_id: AndroidUserId,
            package_id: &str,
            cancellation: &CancellationToken,
        ) -> Result<ApplicationPermissionReport, DeviceError> {
            let mut calls = self.permission_calls.lock().unwrap();
            *calls += 1;
            let call_number = *calls;
            let mut result = report(false, false, false, false);
            result.device_id = self.inventory.device_id;
            result.session_revision = self.inventory.session_revision;
            result.user_id = user_id;
            result.package_id = package_id.to_owned();
            if self.cancel_after_first_permission.load(Ordering::SeqCst) && call_number == 1 {
                cancellation.cancel();
            }
            Ok(result)
        }

        fn estimate_metadata_transfer_bytes(
            &self,
            _user_id: AndroidUserId,
            package_id: &str,
            _locale: &str,
            _cancellation: &CancellationToken,
        ) -> Result<usize, DeviceError> {
            self.estimate_calls.fetch_add(1, AtomicOrdering::SeqCst);
            Ok(self
                .estimated_sizes
                .lock()
                .unwrap()
                .get(package_id)
                .copied()
                .unwrap_or(100))
        }

        fn read_metadata_with_budget(
            &self,
            user_id: AndroidUserId,
            package_id: &str,
            _locale: &str,
            max_transfer_bytes: usize,
            _max_staging_bytes: usize,
            _cancellation: &CancellationToken,
        ) -> Result<ApplicationApkMetadata, DeviceError> {
            self.metadata_limits
                .lock()
                .unwrap()
                .push(max_transfer_bytes);
            if self.metadata_limit_error.load(Ordering::SeqCst) {
                return Err(DeviceError::new(DeviceErrorCode::ApkLimitExceeded)
                    .with_output_details(
                        crate::device::DeviceOperationKind::ReadApk,
                        max_transfer_bytes.saturating_add(1),
                        max_transfer_bytes,
                        crate::device::DeviceOutputStream::Stdout,
                    )
                    .with_transfer_details(
                        max_transfer_bytes.saturating_add(1),
                        max_transfer_bytes.min(_max_staging_bytes),
                    ));
            }
            let mut result = metadata(
                ApplicationLabelState::Available,
                ApplicationIconState::Available,
            );
            result.device_id = self.inventory.device_id;
            result.session_revision = self.inventory.session_revision;
            result.user_id = user_id;
            result.package_id = package_id.to_owned();
            result.transferred_bytes = 100;
            result.peak_staging_bytes = 100;
            if self.metadata_over_budget.load(Ordering::SeqCst) {
                result.transferred_bytes = max_transfer_bytes.saturating_add(1);
                result.peak_staging_bytes = _max_staging_bytes.saturating_add(1);
            }
            Ok(result)
        }

        fn validate_session(
            &self,
            _device_id: DeviceId,
            _session_revision: u64,
            _user_id: AndroidUserId,
            _cancellation: &CancellationToken,
        ) -> Result<(), DeviceError> {
            if self.stale_on_validation.load(Ordering::SeqCst) {
                Err(DeviceError::new(DeviceErrorCode::SelectionExpired))
            } else {
                Ok(())
            }
        }
    }

    fn fake_scan(
        source: &FakeScanSource,
        user_id: AndroidUserId,
        strategy: ScanStrategy,
        cancellation: &CancellationToken,
    ) -> Result<ScanReport, DeviceError> {
        run_scan(
            source,
            source.inventory.device_id,
            source.inventory.session_revision,
            user_id,
            strategy,
            cancellation,
            |_| {},
        )
    }

    #[test]
    fn smart_metadata_sample_is_independent_of_permissions_and_rotates_stably() {
        let apps: Vec<_> = (0..40)
            .map(|index| {
                let mut application = base_app();
                application.package_id = format!("org.example.sample{index:02}");
                ApplicationScanEvidence {
                    application,
                    metadata: None,
                    metadata_state: ScanSectionState::Skipped,
                    metadata_skip_reason: Some(ScanSkipReason::StrategyBudget),
                    metadata_error: None,
                    metadata_diagnostic: None,
                    permissions: None,
                    permission_state: ScanSectionState::Skipped,
                    permission_skip_reason: Some(ScanSkipReason::StrategyBudget),
                    permission_error: None,
                    permission_diagnostic: None,
                }
            })
            .collect();
        let first = metadata_candidates(&apps, ScanStrategy::Smart, 10);
        let repeated = metadata_candidates(&apps, ScanStrategy::Smart, 10);
        let next_rotation = metadata_candidates(&apps, ScanStrategy::Smart, 11);
        assert_eq!(first, repeated);
        assert_eq!(first.len(), 4);
        assert!(
            first
                .iter()
                .all(|candidate| candidate.reason == MetadataSelectionReason::CoverageSample)
        );
        assert_ne!(
            first.iter().map(|item| item.index).collect::<Vec<_>>(),
            next_rotation
                .iter()
                .map(|item| item.index)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn smart_metadata_keeps_triage_priority_and_reserves_a_permission_independent_sample() {
        let apps: Vec<_> = (0..20)
            .map(|index| {
                let mut application = base_app();
                application.package_id = format!("org.example.app{index:02}");
                let mut permissions = report(true, true, true, false);
                permissions.package_id = application.package_id.clone();
                ApplicationScanEvidence {
                    application,
                    metadata: None,
                    metadata_state: ScanSectionState::Skipped,
                    metadata_skip_reason: Some(ScanSkipReason::StrategyBudget),
                    metadata_error: None,
                    metadata_diagnostic: None,
                    permissions: if index < 8 { Some(permissions) } else { None },
                    permission_state: if index < 8 {
                        ScanSectionState::Available
                    } else {
                        ScanSectionState::Skipped
                    },
                    permission_skip_reason: Some(ScanSkipReason::StrategyBudget),
                    permission_error: None,
                    permission_diagnostic: None,
                }
            })
            .collect();
        let candidates = metadata_candidates(&apps, ScanStrategy::Smart, 23);
        assert_eq!(candidates.len(), 4);
        assert_eq!(
            candidates
                .iter()
                .filter(|candidate| candidate.reason == MetadataSelectionReason::Triage)
                .count(),
            2
        );
        assert_eq!(
            candidates
                .iter()
                .filter(|candidate| candidate.reason == MetadataSelectionReason::CoverageSample)
                .count(),
            2
        );
        assert!(candidates.iter().any(|candidate| candidate.index >= 8));
    }

    #[test]
    fn smart_metadata_triage_and_sample_both_prioritize_third_party_apps() {
        let apps: Vec<_> = (0..20)
            .map(|index| {
                let mut application = base_app();
                application.kind = if index < 10 {
                    ApplicationKind::System
                } else {
                    ApplicationKind::ThirdParty
                };
                application.package_id = format!("org.example.fixture{index:02}");
                let mut permissions = report(true, true, true, false);
                permissions.package_id = application.package_id.clone();
                ApplicationScanEvidence {
                    application,
                    metadata: None,
                    metadata_state: ScanSectionState::Skipped,
                    metadata_skip_reason: Some(ScanSkipReason::StrategyBudget),
                    metadata_error: None,
                    metadata_diagnostic: None,
                    permissions: Some(permissions),
                    permission_state: ScanSectionState::Available,
                    permission_skip_reason: None,
                    permission_error: None,
                    permission_diagnostic: None,
                }
            })
            .collect();

        let candidates = metadata_candidates(&apps, ScanStrategy::Smart, 23);
        assert_eq!(candidates.len(), 4);
        assert!(
            candidates[..2]
                .iter()
                .all(|candidate| candidate.reason == MetadataSelectionReason::Triage)
        );
        assert!(
            candidates[2..]
                .iter()
                .all(|candidate| candidate.reason == MetadataSelectionReason::CoverageSample)
        );
        assert!(
            candidates
                .iter()
                .all(|candidate| apps[candidate.index].application.kind
                    == ApplicationKind::ThirdParty)
        );
        let unique: std::collections::HashSet<_> =
            candidates.iter().map(|candidate| candidate.index).collect();
        assert_eq!(unique.len(), candidates.len());
    }

    #[test]
    fn sanitized_detection_scenarios_match_expected_rules_and_classifications() {
        let fixtures = include_str!("../tests/fixtures/detection-scenarios.tsv");
        let mut evaluated = 0;
        for line in fixtures
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
        {
            let fields: Vec<_> = line.split('|').collect();
            assert_eq!(fields.len(), 13, "malformed fixture row: {line}");
            let [
                id,
                kind,
                label,
                icon,
                metadata_state_text,
                permission_text,
                sensitive,
                overlay,
                accessibility,
                admin,
                launcher,
                expected_rules_text,
                expected_classification,
            ] = fields.as_slice()
            else {
                unreachable!("fixture column count checked above");
            };

            let mut application = base_app();
            application.kind = match *kind {
                "system" => ApplicationKind::System,
                "updatedSystem" => ApplicationKind::UpdatedSystem,
                "thirdParty" => ApplicationKind::ThirdParty,
                "unknown" => ApplicationKind::Unknown,
                other => panic!("unknown app kind {other} in {id}"),
            };
            application.launcher_visibility = match *launcher {
                "visible" => LauncherVisibility::Visible,
                "notVisible" => LauncherVisibility::NotVisible,
                "unknown" => LauncherVisibility::Unknown,
                other => panic!("unknown launcher state {other} in {id}"),
            };

            let label_state = match *label {
                "available" => ApplicationLabelState::Available,
                "blank" => ApplicationLabelState::Blank,
                "whitespaceOnly" => ApplicationLabelState::WhitespaceOnly,
                "missing" => ApplicationLabelState::Missing,
                "unknown" => ApplicationLabelState::Unknown,
                other => panic!("unknown label state {other} in {id}"),
            };
            let icon_state = match *icon {
                "available" => ApplicationIconState::Available,
                "missing" => ApplicationIconState::Missing,
                "fullyTransparent" => ApplicationIconState::FullyTransparent,
                "unavailable" => ApplicationIconState::Unavailable,
                "unsupported" => ApplicationIconState::Unsupported,
                "unknown" => ApplicationIconState::Unknown,
                other => panic!("unknown icon state {other} in {id}"),
            };
            let metadata_state = match *metadata_state_text {
                "available" => ScanSectionState::Available,
                "partial" => ScanSectionState::Partial,
                "failed" => ScanSectionState::Failed,
                "unsupported" => ScanSectionState::Unsupported,
                "skipped" => ScanSectionState::Skipped,
                other => panic!("unknown metadata state {other} in {id}"),
            };
            let mut metadata =
                (*metadata_state_text != "skipped").then(|| metadata(label_state, icon_state));
            if *icon == "unsupported" {
                metadata.as_mut().unwrap().warnings.push(ApplicationMetadataWarning {
                    code: crate::application::ApplicationMetadataWarningCode::IconResourceFormatUnsupported,
                    observed: None,
                    limit: None,
                });
            }

            let permission_state = match *permission_text {
                "complete" => ScanSectionState::Available,
                "partial" => ScanSectionState::Partial,
                "skipped" => ScanSectionState::Skipped,
                "unsupported" => ScanSectionState::Unsupported,
                "conflicting" => ScanSectionState::Available,
                other => panic!("unknown permission state {other} in {id}"),
            };
            let mut permissions = (*permission_text != "skipped").then(|| {
                report(
                    *sensitive == "1",
                    *overlay == "1",
                    *accessibility == "1",
                    *admin == "1",
                )
            });
            if *permission_text == "partial" {
                let report = permissions.as_mut().unwrap();
                report.completeness = PermissionReportCompleteness::Partial;
                report.permissions = Observation::Unknown;
            }
            if *permission_text == "conflicting" {
                let overlay_observation = permissions
                    .as_mut()
                    .unwrap()
                    .special_access
                    .iter_mut()
                    .find(|entry| entry.kind == SpecialAccessKind::Overlay)
                    .unwrap();
                overlay_observation.state = Observation::Available(SpecialAccessState::NotEnabled);
                overlay_observation.app_op = Observation::Available(AppOpsMode::Allowed);
            }

            let evidence = normalize_evidence(
                &CollectedApplicationEvidence {
                    application,
                    metadata,
                    metadata_state,
                    permissions,
                    permission_state,
                },
                1234,
            );
            let findings = detect_findings(&evidence);
            let actual_rules: Vec<_> = findings.iter().map(|finding| finding.rule_id).collect();
            let expected_rules: Vec<_> = if *expected_rules_text == "-" {
                Vec::new()
            } else {
                expected_rules_text.split(',').collect()
            };
            assert_eq!(
                actual_rules, expected_rules,
                "unexpected rule results for {id}"
            );
            assert_eq!(
                classify_application(&findings, metadata_state, permission_state),
                match *expected_classification {
                    "NoConcerningFindings" => ApplicationClassification::NoConcerningFindings,
                    "ReviewSuggested" => ApplicationClassification::ReviewSuggested,
                    "ElevatedConcern" => ApplicationClassification::ElevatedConcern,
                    "HighConcern" => ApplicationClassification::HighConcern,
                    "InsufficientEvidence" => ApplicationClassification::InsufficientEvidence,
                    "NotInspected" => ApplicationClassification::NotInspected,
                    other => panic!("unknown expected classification {other} in {id}"),
                },
                "unexpected classification for {id}"
            );
            evaluated += 1;
        }
        assert!(
            evaluated >= 16,
            "the deterministic fixture table must stay representative"
        );
    }

    #[test]
    fn selected_session_mismatch_fails_before_inventory_or_package_reads() {
        let source = FakeScanSource::new(2);
        let error = run_scan(
            &source,
            DeviceId::from_raw(9),
            4,
            AndroidUserId::from_raw(0),
            ScanStrategy::Quick,
            &CancellationToken::new(),
            |_| {},
        )
        .expect_err("a stale panel request cannot scan the newly selected device");
        assert_eq!(error.code, DeviceErrorCode::SelectionExpired);
        assert_eq!(*source.inventory_reads.lock().unwrap(), 0);
        assert_eq!(*source.permission_calls.lock().unwrap(), 0);
    }

    #[test]
    fn quick_scan_uses_inventory_only_and_distinguishes_uninspected_apps() {
        let source = FakeScanSource::new(3);
        let report = fake_scan(
            &source,
            AndroidUserId::from_raw(0),
            ScanStrategy::Quick,
            &CancellationToken::new(),
        )
        .unwrap();
        assert_eq!(report.coverage.metadata_inspected, 0);
        assert_eq!(report.coverage.permission_inspected, 0);
        assert_eq!(report.coverage.apk_transfer_bytes, 0);
        assert_eq!(report.coverage.uninspected_applications, 3);
        assert!(
            report
                .applications
                .iter()
                .all(|item| item.classification == ApplicationClassification::NotInspected)
        );
        assert_eq!(report.completion, ScanCompletion::Partial);
    }

    #[test]
    fn smart_scan_samples_inventory_independently_of_permission_triage_and_stays_bounded() {
        let source = FakeScanSource::new(20);
        let report = fake_scan(
            &source,
            AndroidUserId::from_raw(0),
            ScanStrategy::Smart,
            &CancellationToken::new(),
        )
        .unwrap();
        assert_eq!(report.coverage.permission_inspected, 12);
        assert_eq!(report.coverage.metadata_inspected, 4);
        assert_eq!(report.coverage.metadata_size_estimates, 4);
        assert_eq!(report.coverage.metadata_deferred_for_transfer_budget, 0);
        assert_eq!(report.coverage.metadata_triage_inspected, 0);
        assert_eq!(report.coverage.metadata_coverage_sampled, 4);
        assert_eq!(report.coverage.apk_transfer_bytes, 400);
        assert_eq!(source.metadata_limits.lock().unwrap().len(), 4);
        assert!(report.coverage.uninspected_applications <= 8);
        assert!(
            report
                .applications
                .iter()
                .filter(|item| item.classification == ApplicationClassification::NotInspected)
                .count()
                == report.coverage.uninspected_applications
        );
    }

    #[test]
    fn oversized_apk_candidates_are_deferred_before_transfer_and_do_not_monopolize_the_scan() {
        let source = FakeScanSource::new(20);
        for application in &source.inventory.applications {
            source
                .estimated_sizes
                .lock()
                .unwrap()
                .insert(application.package_id.clone(), 80 * 1024 * 1024);
        }
        let report = fake_scan(
            &source,
            AndroidUserId::from_raw(0),
            ScanStrategy::Smart,
            &CancellationToken::new(),
        )
        .unwrap();
        assert_eq!(report.coverage.metadata_size_estimates, 4);
        assert_eq!(report.coverage.metadata_inspected, 0);
        assert_eq!(report.coverage.metadata_deferred_for_transfer_budget, 4);
        assert_eq!(report.coverage.apk_transfer_bytes, 0);
        assert!(source.metadata_limits.lock().unwrap().is_empty());
        assert_eq!(
            report
                .applications
                .iter()
                .filter(|application| {
                    application.metadata_skip_reason
                        == Some(ScanSkipReason::PerApplicationTransferBudget)
                })
                .count(),
            4
        );
        assert_eq!(report.completion, ScanCompletion::Partial);
    }

    #[test]
    fn deep_scan_keeps_failed_reads_inside_equal_per_candidate_transfer_shares() {
        let source = FakeScanSource::new(16);
        source.metadata_limit_error.store(true, Ordering::SeqCst);
        let report = fake_scan(
            &source,
            AndroidUserId::from_raw(0),
            ScanStrategy::Deep,
            &CancellationToken::new(),
        )
        .unwrap();
        assert_eq!(report.coverage.metadata_inspected, 12);
        assert_eq!(
            report.coverage.apk_transfer_bytes,
            ScanStrategy::Deep.budgets().max_apk_transfer_bytes
        );
        assert_eq!(
            report.coverage.peak_staging_bytes,
            ScanStrategy::Deep.budgets().max_apk_transfer_bytes / 12 - 1
        );
        assert_eq!(
            &source.metadata_limits.lock().unwrap()[..3],
            [
                ScanStrategy::Deep.budgets().max_apk_transfer_bytes / 12 - 1,
                ScanStrategy::Deep.budgets().max_apk_transfer_bytes / 12 - 1,
                ScanStrategy::Deep.budgets().max_apk_transfer_bytes / 12 - 1,
            ]
            .as_slice()
        );
        assert_eq!(report.coverage.failed_sections, 12);
        assert_eq!(report.completion, ScanCompletion::Partial);
    }

    #[test]
    fn scan_rejects_a_metadata_source_that_reports_bytes_or_staging_over_budget() {
        let source = FakeScanSource::new(1);
        source.metadata_over_budget.store(true, Ordering::SeqCst);
        let report = fake_scan(
            &source,
            AndroidUserId::from_raw(0),
            ScanStrategy::Deep,
            &CancellationToken::new(),
        )
        .unwrap();
        assert_eq!(report.coverage.metadata_inspected, 1);
        assert_eq!(report.coverage.failed_sections, 1);
        assert_eq!(
            report.applications[0].metadata_state,
            ScanSectionState::Failed
        );
        assert_eq!(
            report.applications[0].metadata_error,
            Some(DeviceErrorCode::ApkLimitExceeded)
        );
        assert_eq!(
            report.coverage.apk_transfer_bytes,
            ScanStrategy::Deep.budgets().max_apk_transfer_bytes
        );
        assert!(report.coverage.peak_staging_bytes > report.coverage.budget.max_staging_bytes);
        assert_eq!(report.completion, ScanCompletion::Partial);
    }

    #[test]
    fn cancelled_scan_returns_partial_results_and_stops_scheduling() {
        let source = FakeScanSource::new(5);
        source
            .cancel_after_first_permission
            .store(true, Ordering::SeqCst);
        let report = fake_scan(
            &source,
            AndroidUserId::from_raw(0),
            ScanStrategy::Deep,
            &CancellationToken::new(),
        )
        .unwrap();
        assert_eq!(report.completion, ScanCompletion::Cancelled);
        assert_eq!(report.coverage.permission_inspected, 1);
        assert_eq!(*source.permission_calls.lock().unwrap(), 1);
        assert_eq!(
            report
                .applications
                .iter()
                .filter(|item| item.permission_state == ScanSectionState::Available)
                .count(),
            1
        );
        assert!(report.applications.iter().all(|item| {
            item.permission_state != ScanSectionState::Skipped
                || item.permission_skip_reason == Some(ScanSkipReason::Cancelled)
        }));
        assert!(
            report
                .applications
                .iter()
                .all(|item| { item.metadata_skip_reason == Some(ScanSkipReason::Cancelled) })
        );
        assert_eq!(report.coverage.metadata_inspected, 0);
    }

    #[test]
    fn stale_session_discards_the_scan_report() {
        let source = FakeScanSource::new(2);
        source.stale_on_validation.store(true, Ordering::SeqCst);
        let error = fake_scan(
            &source,
            AndroidUserId::from_raw(0),
            ScanStrategy::Quick,
            &CancellationToken::new(),
        )
        .expect_err("stale session must discard results");
        assert_eq!(error.code, DeviceErrorCode::SelectionExpired);
    }
}
