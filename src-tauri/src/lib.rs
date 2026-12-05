#![forbid(unsafe_code)]

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use sairtrace_adb::AdbDeviceService;
use sairtrace_core::application::{
    AndroidUser, AndroidUserId, AndroidUserKind, ApplicationApkMetadata, ApplicationEnabledState,
    ApplicationIconState, ApplicationInventory, ApplicationInventoryService, ApplicationKind,
    ApplicationLabelState, ApplicationMetadataService, ApplicationMetadataWarning,
    ApplicationMetadataWarningCode, ApplicationUsersSnapshot, InstalledApplication,
    InventoryCompleteness, InventoryIssue, LauncherVisibility, Observation,
};
use sairtrace_core::detection::{
    ApplicationClassification, ApplicationScanResult, ConcernLevel, DetectionFinding, EvidenceCode,
    EvidenceCollectionState, EvidenceConfidence, EvidenceFact, EvidenceFreshness,
    EvidenceProvenance, EvidenceReliability, EvidenceSource, FindingInterpretation, ScanBudgets,
    ScanCompletion, ScanProgress, ScanReport, ScanSectionState, ScanSkipReason, ScanStage,
    ScanStrategy, run_scan,
};
use sairtrace_core::device::{
    AdbToolSource, CancellationToken, DeviceError, DeviceErrorCode, DeviceId, DeviceMetadata,
    DeviceOperationKind, DeviceOutputStream, DeviceService, DeviceSnapshot, DeviceState,
    DeviceSummary, DeviceTransport, MetadataField, MetadataUnavailableReason,
};
use sairtrace_core::permission::{
    AppOpsMode, ApplicationAppOp, ApplicationPermission, ApplicationPermissionReport,
    ApplicationPermissionService, PermissionEvidence, PermissionEvidenceScope,
    PermissionEvidenceSource, PermissionGrantState, PermissionIssue, PermissionProbeDiagnostic,
    PermissionProbeOperation, PermissionProbeOutcome, PermissionReportCompleteness,
    PermissionReportLimitation, PermissionRequestState, SpecialAccessKind,
    SpecialAccessObservation, SpecialAccessState,
};
use serde::Serialize;
use tauri::{AppHandle, Emitter, State, async_runtime};

pub fn run() {
    tauri::Builder::default()
        .manage(AppState::new())
        .invoke_handler(tauri::generate_handler![
            refresh_devices,
            cancel_device_operation,
            select_device,
            clear_device_selection,
            read_selected_device_metadata,
            list_application_users,
            read_application_inventory,
            read_application_metadata,
            read_application_permissions,
            run_threat_scan
        ])
        .run(tauri::generate_context!())
        .expect("failed to start the SairTrace desktop shell");
}

struct AppState {
    devices: Arc<AdbDeviceService>,
    operations: Mutex<OperationRegistry>,
}

impl AppState {
    fn new() -> Self {
        Self {
            devices: Arc::new(AdbDeviceService::new()),
            operations: Mutex::new(OperationRegistry::default()),
        }
    }

    fn begin_operation(&self, operation_id: &str) -> Result<CancellationToken, UiError> {
        self.operations
            .lock()
            .map_err(|_| UiError::internal())?
            .begin(operation_id)
            .map_err(UiError::from)
    }

    fn finish_operation(&self, operation_id: &str) -> Result<(), UiError> {
        self.operations
            .lock()
            .map_err(|_| UiError::internal())?
            .finish(operation_id);
        Ok(())
    }
}

#[derive(Default)]
struct OperationRegistry {
    active: HashMap<String, CancellationToken>,
}

impl OperationRegistry {
    fn begin(&mut self, operation_id: &str) -> Result<CancellationToken, DeviceError> {
        if !valid_operation_id(operation_id) || self.active.contains_key(operation_id) {
            return Err(DeviceError::new(DeviceErrorCode::InvalidOperationId));
        }
        if !self.active.is_empty() {
            return Err(DeviceError::new(DeviceErrorCode::Busy));
        }

        let token = CancellationToken::new();
        self.active.insert(operation_id.to_owned(), token.clone());
        Ok(token)
    }

    fn cancel(&self, operation_id: &str) -> Result<bool, DeviceError> {
        if !valid_operation_id(operation_id) {
            return Err(DeviceError::new(DeviceErrorCode::InvalidOperationId));
        }
        let Some(token) = self.active.get(operation_id) else {
            return Ok(false);
        };
        token.cancel();
        Ok(true)
    }

    fn finish(&mut self, operation_id: &str) {
        self.active.remove(operation_id);
    }
}

fn valid_operation_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
}

async fn run_device_operation<T, F>(
    state: &AppState,
    operation_id: String,
    action: F,
) -> Result<T, UiError>
where
    T: Send + 'static,
    F: FnOnce(Arc<AdbDeviceService>, CancellationToken) -> Result<T, DeviceError> + Send + 'static,
{
    let token = state.begin_operation(&operation_id)?;
    let devices = Arc::clone(&state.devices);
    let task = async_runtime::spawn_blocking(move || action(devices, token));
    let result = match task.await {
        Ok(result) => result.map_err(UiError::from),
        Err(_) => Err(UiError::internal()),
    };
    state.finish_operation(&operation_id)?;
    result
}

#[tauri::command]
async fn refresh_devices(
    state: State<'_, AppState>,
    operation_id: String,
) -> Result<DeviceSnapshotDto, UiError> {
    let snapshot = run_device_operation(&state, operation_id, |devices, cancellation| {
        devices.refresh(&cancellation)
    })
    .await?;
    Ok(snapshot.into())
}

#[tauri::command]
fn cancel_device_operation(
    state: State<'_, AppState>,
    operation_id: String,
) -> Result<bool, UiError> {
    state
        .operations
        .lock()
        .map_err(|_| UiError::internal())?
        .cancel(&operation_id)
        .map_err(UiError::from)
}

#[tauri::command]
fn select_device(
    state: State<'_, AppState>,
    device_id: u64,
    revision: u64,
    operator_authorized: bool,
) -> Result<SelectedDeviceDto, UiError> {
    let selected = state
        .devices
        .select(DeviceId::from_raw(device_id), revision, operator_authorized)
        .map_err(UiError::from)?;
    Ok(SelectedDeviceDto {
        device_id: selected.device_id.raw(),
        revision: selected.revision,
    })
}

#[tauri::command]
fn clear_device_selection(state: State<'_, AppState>) -> Result<(), UiError> {
    state.devices.clear_selection().map_err(UiError::from)
}

#[tauri::command]
async fn read_selected_device_metadata(
    state: State<'_, AppState>,
    operation_id: String,
) -> Result<DeviceMetadataDto, UiError> {
    let metadata = run_device_operation(&state, operation_id, |devices, cancellation| {
        devices.read_selected_metadata(&cancellation)
    })
    .await?;
    Ok(metadata.into())
}

#[tauri::command]
async fn list_application_users(
    state: State<'_, AppState>,
    operation_id: String,
) -> Result<ApplicationUsersSnapshotDto, UiError> {
    let users = run_device_operation(&state, operation_id, |devices, cancellation| {
        devices.list_application_users(&cancellation)
    })
    .await?;
    Ok(users.into())
}

#[tauri::command]
async fn read_application_inventory(
    state: State<'_, AppState>,
    operation_id: String,
    user_id: u32,
) -> Result<ApplicationInventoryDto, UiError> {
    let inventory = run_device_operation(&state, operation_id, move |devices, cancellation| {
        devices.read_application_inventory(AndroidUserId::from_raw(user_id), &cancellation)
    })
    .await?;
    Ok(inventory.into())
}

#[tauri::command]
async fn read_application_metadata(
    state: State<'_, AppState>,
    operation_id: String,
    user_id: u32,
    package_id: String,
    locale: String,
) -> Result<ApplicationApkMetadataDto, UiError> {
    let metadata = run_device_operation(&state, operation_id, move |devices, cancellation| {
        devices.read_application_metadata(
            AndroidUserId::from_raw(user_id),
            &package_id,
            &locale,
            &cancellation,
        )
    })
    .await?;
    Ok(metadata.into())
}

#[tauri::command]
async fn read_application_permissions(
    state: State<'_, AppState>,
    operation_id: String,
    user_id: u32,
    package_id: String,
) -> Result<ApplicationPermissionReportDto, UiError> {
    let report = run_device_operation(&state, operation_id, move |devices, cancellation| {
        devices.read_application_permissions(
            AndroidUserId::from_raw(user_id),
            &package_id,
            &cancellation,
        )
    })
    .await?;
    Ok(report.into())
}

#[tauri::command]
async fn run_threat_scan(
    state: State<'_, AppState>,
    app: AppHandle,
    operation_id: String,
    device_id: u64,
    session_revision: u64,
    user_id: u32,
    strategy: String,
) -> Result<ThreatScanReportDto, UiError> {
    let strategy = parse_scan_strategy(&strategy).ok_or_else(UiError::invalid_scan_strategy)?;
    let event_operation_id = operation_id.clone();
    let report = run_device_operation(&state, operation_id, move |devices, cancellation| {
        let _selection_lease = devices.lock_scan_selection()?;
        let mut progress = move |progress: ScanProgress| {
            let payload =
                ThreatScanProgressDto::from_progress(event_operation_id.clone(), progress);
            let _ = app.emit("threat-scan-progress", payload);
        };
        run_scan(
            devices.as_ref(),
            DeviceId::from_raw(device_id),
            session_revision,
            AndroidUserId::from_raw(user_id),
            strategy,
            &cancellation,
            &mut progress,
        )
    })
    .await?;
    Ok(report.into())
}

fn parse_scan_strategy(value: &str) -> Option<ScanStrategy> {
    match value {
        "quick" => Some(ScanStrategy::Quick),
        "smart" => Some(ScanStrategy::Smart),
        "deep" => Some(ScanStrategy::Deep),
        _ => None,
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ThreatScanProgressDto {
    operation_id: String,
    device_id: u64,
    session_revision: u64,
    user_id: u32,
    strategy: &'static str,
    stage: &'static str,
    completed: usize,
    total: usize,
    current_package_id: Option<String>,
    newly_observed_findings: Vec<PackageFindingDto>,
    apk_transfer_bytes: usize,
}

impl ThreatScanProgressDto {
    fn from_progress(operation_id: String, progress: ScanProgress) -> Self {
        Self {
            operation_id,
            device_id: progress.device_id.raw(),
            session_revision: progress.session_revision,
            user_id: progress.user_id.raw(),
            strategy: scan_strategy_name(progress.strategy),
            stage: scan_stage_name(progress.stage),
            completed: progress.completed,
            total: progress.total,
            current_package_id: progress.current_package_id,
            newly_observed_findings: progress
                .newly_observed_findings
                .into_iter()
                .map(|(package_id, finding)| PackageFindingDto {
                    package_id,
                    finding: finding.into(),
                })
                .collect(),
            apk_transfer_bytes: progress.apk_transfer_bytes,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ThreatScanReportDto {
    device_id: u64,
    session_revision: u64,
    user_id: u32,
    strategy: &'static str,
    completion: &'static str,
    coverage: ScanCoverageDto,
    applications: Vec<ApplicationScanResultDto>,
    findings: Vec<PackageFindingDto>,
    generated_at_unix_ms: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScanCoverageDto {
    inventory_complete: bool,
    total_applications: usize,
    permission_inspected: usize,
    metadata_inspected: usize,
    partial_applications: usize,
    failed_sections: usize,
    skipped_sections: usize,
    uninspected_applications: usize,
    apk_transfer_bytes: usize,
    peak_staging_bytes: usize,
    max_concurrent_operations: usize,
    elapsed_milliseconds: u64,
    budget: ScanBudgetsDto,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScanBudgetsDto {
    max_permission_inspections: usize,
    max_metadata_inspections: usize,
    max_apk_transfer_bytes: usize,
    max_staging_bytes: usize,
    max_duration_milliseconds: u64,
    max_concurrent_operations: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ApplicationScanResultDto {
    package_id: String,
    application_kind: &'static str,
    classification: &'static str,
    metadata_state: &'static str,
    permission_state: &'static str,
    metadata_skip_reason: Option<&'static str>,
    permission_skip_reason: Option<&'static str>,
    metadata_error: Option<&'static str>,
    permission_error: Option<&'static str>,
    findings: Vec<DetectionFindingDto>,
    evidence: Vec<EvidenceFactDto>,
    limitations: Vec<&'static str>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct PackageFindingDto {
    package_id: String,
    finding: DetectionFindingDto,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct DetectionFindingDto {
    rule_id: &'static str,
    concern: &'static str,
    evidence_confidence: &'static str,
    interpretation: &'static str,
    title: &'static str,
    explanation: &'static str,
    supporting_evidence: Vec<EvidenceFactDto>,
    context_evidence: Vec<EvidenceFactDto>,
    counter_evidence: Vec<EvidenceFactDto>,
    limitations: Vec<&'static str>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct EvidenceFactDto {
    code: &'static str,
    value: String,
    provenance: EvidenceProvenanceDto,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct EvidenceProvenanceDto {
    source: &'static str,
    collection_state: &'static str,
    reliability: &'static str,
    freshness: &'static str,
    observed_at_unix_ms: Option<u64>,
}

impl From<ScanReport> for ThreatScanReportDto {
    fn from(report: ScanReport) -> Self {
        let coverage = report.coverage;
        Self {
            device_id: report.device_id.raw(),
            session_revision: report.session_revision,
            user_id: report.user_id.raw(),
            strategy: scan_strategy_name(report.strategy),
            completion: match report.completion {
                ScanCompletion::Complete => "complete",
                ScanCompletion::Partial => "partial",
                ScanCompletion::Cancelled => "cancelled",
            },
            coverage: ScanCoverageDto {
                inventory_complete: coverage.inventory_complete,
                total_applications: coverage.total_applications,
                permission_inspected: coverage.permission_inspected,
                metadata_inspected: coverage.metadata_inspected,
                partial_applications: coverage.partial_applications,
                failed_sections: coverage.failed_sections,
                skipped_sections: coverage.skipped_sections,
                uninspected_applications: coverage.uninspected_applications,
                apk_transfer_bytes: coverage.apk_transfer_bytes,
                peak_staging_bytes: coverage.peak_staging_bytes,
                max_concurrent_operations: coverage.max_concurrent_operations,
                elapsed_milliseconds: coverage.elapsed_milliseconds,
                budget: coverage.budget.into(),
            },
            applications: report.applications.into_iter().map(Into::into).collect(),
            findings: report
                .findings
                .into_iter()
                .map(|(package_id, finding)| PackageFindingDto {
                    package_id,
                    finding: finding.into(),
                })
                .collect(),
            generated_at_unix_ms: report.generated_at_unix_ms,
        }
    }
}

impl From<ScanBudgets> for ScanBudgetsDto {
    fn from(budget: ScanBudgets) -> Self {
        Self {
            max_permission_inspections: budget.max_permission_inspections,
            max_metadata_inspections: budget.max_metadata_inspections,
            max_apk_transfer_bytes: budget.max_apk_transfer_bytes,
            max_staging_bytes: budget.max_staging_bytes,
            max_duration_milliseconds: budget.max_duration.as_millis().min(u64::MAX as u128) as u64,
            max_concurrent_operations: budget.max_concurrent_operations,
        }
    }
}

impl From<ApplicationScanResult> for ApplicationScanResultDto {
    fn from(result: ApplicationScanResult) -> Self {
        Self {
            package_id: result.package_id,
            application_kind: application_kind_name(result.application_kind),
            classification: application_classification_name(result.classification),
            metadata_state: scan_section_state_name(result.metadata_state),
            permission_state: scan_section_state_name(result.permission_state),
            metadata_skip_reason: result.metadata_skip_reason.map(scan_skip_reason_name),
            permission_skip_reason: result.permission_skip_reason.map(scan_skip_reason_name),
            metadata_error: result.metadata_error.map(device_error_code_name),
            permission_error: result.permission_error.map(device_error_code_name),
            findings: result.findings.into_iter().map(Into::into).collect(),
            evidence: result.evidence.into_iter().map(Into::into).collect(),
            limitations: result.limitations,
        }
    }
}

impl From<DetectionFinding> for DetectionFindingDto {
    fn from(finding: DetectionFinding) -> Self {
        Self {
            rule_id: finding.rule_id,
            concern: match finding.concern {
                ConcernLevel::ReviewSuggested => "reviewSuggested",
                ConcernLevel::ElevatedConcern => "elevatedConcern",
                ConcernLevel::HighConcern => "highConcern",
            },
            evidence_confidence: match finding.evidence_confidence {
                EvidenceConfidence::Limited => "limited",
                EvidenceConfidence::Moderate => "moderate",
                EvidenceConfidence::Strong => "strong",
            },
            interpretation: match finding.interpretation {
                FindingInterpretation::ConfirmedObservation => "confirmedObservation",
                FindingInterpretation::InferredConcern => "inferredConcern",
            },
            title: finding.title,
            explanation: finding.explanation,
            supporting_evidence: finding
                .supporting_evidence
                .into_iter()
                .map(Into::into)
                .collect(),
            context_evidence: finding
                .context_evidence
                .into_iter()
                .map(Into::into)
                .collect(),
            counter_evidence: finding
                .counter_evidence
                .into_iter()
                .map(Into::into)
                .collect(),
            limitations: finding.limitations,
        }
    }
}

impl From<EvidenceFact> for EvidenceFactDto {
    fn from(fact: EvidenceFact) -> Self {
        Self {
            code: evidence_code_name(fact.code),
            value: fact.value,
            provenance: fact.provenance.into(),
        }
    }
}

impl From<EvidenceProvenance> for EvidenceProvenanceDto {
    fn from(provenance: EvidenceProvenance) -> Self {
        Self {
            source: match provenance.source {
                EvidenceSource::PackageManagerInventory => "packageManagerInventory",
                EvidenceSource::ApkResourceExtraction => "apkResourceExtraction",
                EvidenceSource::PackageManagerPermissions => "packageManagerPermissions",
                EvidenceSource::AppOps => "appOps",
                EvidenceSource::SpecialAccessSettings => "specialAccessSettings",
            },
            collection_state: evidence_collection_state_name(provenance.collection_state),
            reliability: match provenance.reliability {
                EvidenceReliability::Direct => "direct",
                EvidenceReliability::Derived => "derived",
                EvidenceReliability::Conflicting => "conflicting",
                EvidenceReliability::Unknown => "unknown",
            },
            freshness: match provenance.freshness {
                EvidenceFreshness::Fresh => "fresh",
                EvidenceFreshness::Stale => "stale",
                EvidenceFreshness::Unknown => "unknown",
            },
            observed_at_unix_ms: provenance.observed_at_unix_ms,
        }
    }
}

fn scan_strategy_name(strategy: ScanStrategy) -> &'static str {
    match strategy {
        ScanStrategy::Quick => "quick",
        ScanStrategy::Smart => "smart",
        ScanStrategy::Deep => "deep",
    }
}

fn scan_stage_name(stage: ScanStage) -> &'static str {
    match stage {
        ScanStage::Inventory => "inventory",
        ScanStage::PermissionInspection => "permissionInspection",
        ScanStage::MetadataInspection => "metadataInspection",
        ScanStage::Finalizing => "finalizing",
    }
}

fn scan_section_state_name(state: ScanSectionState) -> &'static str {
    match state {
        ScanSectionState::Available => "available",
        ScanSectionState::Partial => "partial",
        ScanSectionState::Unavailable => "unavailable",
        ScanSectionState::Unsupported => "unsupported",
        ScanSectionState::Failed => "failed",
        ScanSectionState::Skipped => "skipped",
        ScanSectionState::Stale => "stale",
        ScanSectionState::Cancelled => "cancelled",
    }
}

fn scan_skip_reason_name(reason: ScanSkipReason) -> &'static str {
    match reason {
        ScanSkipReason::StrategyBudget => "strategyBudget",
        ScanSkipReason::NoTriageIndicator => "noTriageIndicator",
        ScanSkipReason::AggregateTransferBudget => "aggregateTransferBudget",
        ScanSkipReason::TimeBudget => "timeBudget",
        ScanSkipReason::Cancelled => "cancelled",
    }
}

fn evidence_collection_state_name(state: EvidenceCollectionState) -> &'static str {
    match state {
        EvidenceCollectionState::Available => "available",
        EvidenceCollectionState::Partial => "partial",
        EvidenceCollectionState::Unavailable => "unavailable",
        EvidenceCollectionState::Unsupported => "unsupported",
        EvidenceCollectionState::Failed => "failed",
        EvidenceCollectionState::Skipped => "skipped",
        EvidenceCollectionState::Stale => "stale",
    }
}

fn application_kind_name(kind: ApplicationKind) -> &'static str {
    match kind {
        ApplicationKind::System => "system",
        ApplicationKind::UpdatedSystem => "updatedSystem",
        ApplicationKind::ThirdParty => "thirdParty",
        ApplicationKind::Unknown => "unknown",
    }
}

fn application_classification_name(classification: ApplicationClassification) -> &'static str {
    match classification {
        ApplicationClassification::NoConcerningFindings => "noConcerningFindings",
        ApplicationClassification::ReviewSuggested => "reviewSuggested",
        ApplicationClassification::ElevatedConcern => "elevatedConcern",
        ApplicationClassification::HighConcern => "highConcern",
        ApplicationClassification::InsufficientEvidence => "insufficientEvidence",
    }
}

fn evidence_code_name(code: EvidenceCode) -> &'static str {
    match code {
        EvidenceCode::ApplicationKind => "applicationKind",
        EvidenceCode::LauncherVisibility => "launcherVisibility",
        EvidenceCode::InstallerPackage => "installerPackage",
        EvidenceCode::FirstInstallTime => "firstInstallTime",
        EvidenceCode::LastUpdateTime => "lastUpdateTime",
        EvidenceCode::ApplicationLabel => "applicationLabel",
        EvidenceCode::ApplicationIcon => "applicationIcon",
        EvidenceCode::RequestedPermission => "requestedPermission",
        EvidenceCode::GrantedPermission => "grantedPermission",
        EvidenceCode::AppOperation => "appOperation",
        EvidenceCode::SpecialAccess => "specialAccess",
    }
}

fn device_error_code_name(code: DeviceErrorCode) -> &'static str {
    match code {
        DeviceErrorCode::AdbNotFound => "adbNotFound",
        DeviceErrorCode::InvalidAdbExecutable => "invalidAdbExecutable",
        DeviceErrorCode::AdbCommandFailed => "adbCommandFailed",
        DeviceErrorCode::TimedOut => "timedOut",
        DeviceErrorCode::Cancelled => "cancelled",
        DeviceErrorCode::OutputLimitExceeded => "outputLimitExceeded",
        DeviceErrorCode::MalformedResponse => "malformedResponse",
        DeviceErrorCode::UnsupportedResponseFormat => "unsupportedResponseFormat",
        DeviceErrorCode::TooManyDevices => "tooManyDevices",
        DeviceErrorCode::TooManyUsers => "tooManyUsers",
        DeviceErrorCode::NoSuchDevice => "noSuchDevice",
        DeviceErrorCode::DeviceNotReady => "deviceNotReady",
        DeviceErrorCode::UnsupportedTransport => "unsupportedTransport",
        DeviceErrorCode::SessionIdentityUnavailable => "sessionIdentityUnavailable",
        DeviceErrorCode::SelectionRequired => "selectionRequired",
        DeviceErrorCode::SelectionExpired => "selectionExpired",
        DeviceErrorCode::AuthorizationRequired => "authorizationRequired",
        DeviceErrorCode::UserNotAvailable => "userNotAvailable",
        DeviceErrorCode::InventoryLimitExceeded => "inventoryLimitExceeded",
        DeviceErrorCode::ApkToolsNotFound => "apkToolsNotFound",
        DeviceErrorCode::InvalidPackageId => "invalidPackageId",
        DeviceErrorCode::ApplicationNotInInventory => "applicationNotInInventory",
        DeviceErrorCode::ApplicationInventoryStale => "applicationInventoryStale",
        DeviceErrorCode::ApkNotAccessible => "apkNotAccessible",
        DeviceErrorCode::ApkMalformed => "apkMalformed",
        DeviceErrorCode::ApkLimitExceeded => "apkLimitExceeded",
        DeviceErrorCode::BuildToolFailed => "buildToolFailed",
        DeviceErrorCode::Busy => "busy",
        DeviceErrorCode::InvalidOperationId => "invalidOperationId",
        DeviceErrorCode::Internal => "internal",
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UiError {
    code: &'static str,
    message: &'static str,
    diagnostic: Option<DeviceDiagnosticDto>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DeviceDiagnosticDto {
    operation: &'static str,
    output_stream: &'static str,
    observed_bytes: usize,
    limit_bytes: usize,
}

impl UiError {
    const fn internal() -> Self {
        Self {
            code: "internal",
            message: "The device request could not be completed due to an internal error.",
            diagnostic: None,
        }
    }

    const fn invalid_scan_strategy() -> Self {
        Self {
            code: "invalidScanStrategy",
            message: "Choose a supported scan strategy.",
            diagnostic: None,
        }
    }
}

impl From<DeviceError> for UiError {
    fn from(error: DeviceError) -> Self {
        let code = match error.code {
            DeviceErrorCode::AdbNotFound => "adbNotFound",
            DeviceErrorCode::InvalidAdbExecutable => "invalidAdbExecutable",
            DeviceErrorCode::AdbCommandFailed => "adbCommandFailed",
            DeviceErrorCode::TimedOut => "timedOut",
            DeviceErrorCode::Cancelled => "cancelled",
            DeviceErrorCode::OutputLimitExceeded => "outputLimitExceeded",
            DeviceErrorCode::MalformedResponse => "malformedResponse",
            DeviceErrorCode::UnsupportedResponseFormat => "unsupportedResponseFormat",
            DeviceErrorCode::TooManyDevices => "tooManyDevices",
            DeviceErrorCode::TooManyUsers => "tooManyUsers",
            DeviceErrorCode::NoSuchDevice => "noSuchDevice",
            DeviceErrorCode::DeviceNotReady => "deviceNotReady",
            DeviceErrorCode::UnsupportedTransport => "unsupportedTransport",
            DeviceErrorCode::SessionIdentityUnavailable => "sessionIdentityUnavailable",
            DeviceErrorCode::SelectionRequired => "selectionRequired",
            DeviceErrorCode::SelectionExpired => "selectionExpired",
            DeviceErrorCode::AuthorizationRequired => "authorizationRequired",
            DeviceErrorCode::UserNotAvailable => "userNotAvailable",
            DeviceErrorCode::InventoryLimitExceeded => "inventoryLimitExceeded",
            DeviceErrorCode::ApkToolsNotFound => "apkToolsNotFound",
            DeviceErrorCode::InvalidPackageId => "invalidPackageId",
            DeviceErrorCode::ApplicationNotInInventory => "applicationNotInInventory",
            DeviceErrorCode::ApplicationInventoryStale => "applicationInventoryStale",
            DeviceErrorCode::ApkNotAccessible => "apkNotAccessible",
            DeviceErrorCode::ApkMalformed => "apkMalformed",
            DeviceErrorCode::ApkLimitExceeded => "apkLimitExceeded",
            DeviceErrorCode::BuildToolFailed => "buildToolFailed",
            DeviceErrorCode::Busy => "busy",
            DeviceErrorCode::InvalidOperationId => "invalidOperationId",
            DeviceErrorCode::Internal => "internal",
        };
        Self {
            code,
            message: error.safe_message(),
            diagnostic: match (
                error.operation,
                error.output_stream,
                error.observed_bytes,
                error.limit_bytes,
            ) {
                (Some(operation), Some(output_stream), Some(observed_bytes), Some(limit_bytes)) => {
                    Some(DeviceDiagnosticDto {
                        operation: operation_label(operation),
                        output_stream: match output_stream {
                            DeviceOutputStream::Stdout => "stdout",
                            DeviceOutputStream::Stderr => "stderr",
                        },
                        observed_bytes,
                        limit_bytes,
                    })
                }
                _ => None,
            },
        }
    }
}

fn operation_label(operation: DeviceOperationKind) -> &'static str {
    match operation {
        DeviceOperationKind::ListUsers => "listUsers",
        DeviceOperationKind::ListPackages => "listPackages",
        DeviceOperationKind::DumpPackages => "dumpPackages",
        DeviceOperationKind::QueryLaunchers => "queryLaunchers",
        DeviceOperationKind::ResolveApkPaths => "resolveApkPaths",
        DeviceOperationKind::ReadApk => "readApk",
        DeviceOperationKind::DumpApplicationPermissions => "dumpApplicationPermissions",
        DeviceOperationKind::ReadApplicationAppOps => "readApplicationAppOps",
        DeviceOperationKind::ReadSecureSetting => "readSecureSetting",
        DeviceOperationKind::DumpDevicePolicy => "dumpDevicePolicy",
        DeviceOperationKind::DumpDeviceIdle => "dumpDeviceIdle",
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AdbToolDto {
    version: String,
    source: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DeviceSummaryDto {
    id: u64,
    state: &'static str,
    transport: &'static str,
    session_identity_available: bool,
    identity_hint: String,
    model_hint: Option<String>,
    product_hint: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DeviceSnapshotDto {
    revision: u64,
    tool: AdbToolDto,
    devices: Vec<DeviceSummaryDto>,
    selected: Option<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SelectedDeviceDto {
    device_id: u64,
    revision: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MetadataFieldDto {
    state: &'static str,
    value: Option<String>,
    reason: Option<&'static str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DeviceMetadataDto {
    manufacturer: MetadataFieldDto,
    model: MetadataFieldDto,
    android_release: MetadataFieldDto,
    api_level: MetadataFieldDto,
}

impl From<DeviceSnapshot> for DeviceSnapshotDto {
    fn from(snapshot: DeviceSnapshot) -> Self {
        Self {
            revision: snapshot.revision,
            tool: AdbToolDto {
                version: snapshot.tool.version,
                source: match snapshot.tool.source {
                    AdbToolSource::AndroidSdkRoot => "androidSdkRoot",
                    AdbToolSource::AndroidHome => "androidHome",
                    AdbToolSource::StandardSdkLocation => "standardSdkLocation",
                },
            },
            devices: snapshot.devices.into_iter().map(Into::into).collect(),
            selected: snapshot.selected.map(DeviceId::raw),
        }
    }
}

impl From<DeviceSummary> for DeviceSummaryDto {
    fn from(device: DeviceSummary) -> Self {
        Self {
            id: device.id.raw(),
            state: match device.state {
                DeviceState::Ready => "ready",
                DeviceState::Unauthorized => "unauthorized",
                DeviceState::Offline => "offline",
                DeviceState::Unsupported => "unsupported",
            },
            transport: match device.transport {
                DeviceTransport::Usb => "usb",
                DeviceTransport::Emulator => "emulator",
                DeviceTransport::NetworkUnsupported => "networkUnsupported",
                DeviceTransport::Unknown => "unknown",
            },
            session_identity_available: device.session_identity_available,
            identity_hint: device.identity_hint,
            model_hint: device.model_hint,
            product_hint: device.product_hint,
        }
    }
}

impl From<DeviceMetadata> for DeviceMetadataDto {
    fn from(metadata: DeviceMetadata) -> Self {
        Self {
            manufacturer: metadata.manufacturer.into(),
            model: metadata.model.into(),
            android_release: metadata.android_release.into(),
            api_level: metadata.api_level.into(),
        }
    }
}

impl From<MetadataField> for MetadataFieldDto {
    fn from(field: MetadataField) -> Self {
        match field {
            MetadataField::Available(value) => Self {
                state: "available",
                value: Some(value),
                reason: None,
            },
            MetadataField::Unavailable(reason) => Self {
                state: "unavailable",
                value: None,
                reason: Some(match reason {
                    MetadataUnavailableReason::EmptyValue => "empty",
                    MetadataUnavailableReason::InvalidValue => "invalid",
                }),
            },
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AndroidUserDto {
    id: u32,
    kind: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ApplicationUsersSnapshotDto {
    device_id: u64,
    session_revision: u64,
    users: Vec<AndroidUserDto>,
}

#[derive(Serialize)]
#[serde(tag = "state", content = "value", rename_all = "camelCase")]
enum ObservationDto<T> {
    Available(T),
    Unavailable,
    Unsupported,
    Unknown,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InstalledApplicationDto {
    package_id: String,
    version_name: ObservationDto<String>,
    version_code: ObservationDto<String>,
    uid: ObservationDto<u32>,
    kind: &'static str,
    enabled_state: &'static str,
    installer_package: ObservationDto<String>,
    first_install_time: ObservationDto<String>,
    last_update_time: ObservationDto<String>,
    launcher_visibility: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ApplicationInventoryDto {
    device_id: u64,
    session_revision: u64,
    user: AndroidUserDto,
    applications: Vec<InstalledApplicationDto>,
    completeness: &'static str,
    issues: Vec<&'static str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LocalizedApplicationLabelDto {
    locale: String,
    state: &'static str,
    value: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ApplicationIconMetadataDto {
    state: &'static str,
    adaptive: bool,
    data_url: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ApplicationManifestMetadataDto {
    package_id: ObservationDto<String>,
    version_name: ObservationDto<String>,
    version_code: ObservationDto<String>,
    minimum_sdk: ObservationDto<u32>,
    target_sdk: ObservationDto<u32>,
    split_names: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SigningCertificateMetadataDto {
    scheme: String,
    subject: String,
    issuer: String,
    valid_from: String,
    valid_until: String,
    sha256_fingerprint: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ApplicationMetadataWarningDto {
    code: &'static str,
    observed: Option<u64>,
    limit: Option<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ApplicationApkMetadataDto {
    device_id: u64,
    session_revision: u64,
    user_id: u32,
    package_id: String,
    selected_locale: String,
    labels: Vec<LocalizedApplicationLabelDto>,
    icon: ApplicationIconMetadataDto,
    manifest: ApplicationManifestMetadataDto,
    signing_certificates: ObservationDto<Vec<SigningCertificateMetadataDto>>,
    transferred_bytes: usize,
    peak_staging_bytes: usize,
    warnings: Vec<ApplicationMetadataWarningDto>,
}

impl<T> From<Observation<T>> for ObservationDto<T> {
    fn from(value: Observation<T>) -> Self {
        match value {
            Observation::Available(value) => Self::Available(value),
            Observation::Unavailable => Self::Unavailable,
            Observation::Unsupported => Self::Unsupported,
            Observation::Unknown => Self::Unknown,
        }
    }
}

fn map_observation<T, U>(value: Observation<T>, map: impl FnOnce(T) -> U) -> ObservationDto<U> {
    match value {
        Observation::Available(value) => ObservationDto::Available(map(value)),
        Observation::Unavailable => ObservationDto::Unavailable,
        Observation::Unsupported => ObservationDto::Unsupported,
        Observation::Unknown => ObservationDto::Unknown,
    }
}

impl From<AndroidUser> for AndroidUserDto {
    fn from(user: AndroidUser) -> Self {
        Self {
            id: user.id.raw(),
            kind: match user.kind {
                AndroidUserKind::Primary => "primary",
                AndroidUserKind::ManagedProfile => "managedProfile",
                AndroidUserKind::Guest => "guest",
                AndroidUserKind::Restricted => "restricted",
                AndroidUserKind::Unknown => "unknown",
            },
        }
    }
}

impl From<ApplicationUsersSnapshot> for ApplicationUsersSnapshotDto {
    fn from(snapshot: ApplicationUsersSnapshot) -> Self {
        Self {
            device_id: snapshot.device_id.raw(),
            session_revision: snapshot.session_revision,
            users: snapshot.users.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<InstalledApplication> for InstalledApplicationDto {
    fn from(application: InstalledApplication) -> Self {
        Self {
            package_id: application.package_id,
            version_name: application.version_name.into(),
            version_code: map_observation(application.version_code, |value| value.to_string()),
            uid: application.uid.into(),
            kind: match application.kind {
                ApplicationKind::System => "system",
                ApplicationKind::UpdatedSystem => "updatedSystem",
                ApplicationKind::ThirdParty => "thirdParty",
                ApplicationKind::Unknown => "unknown",
            },
            enabled_state: match application.enabled_state {
                ApplicationEnabledState::Default => "default",
                ApplicationEnabledState::Enabled => "enabled",
                ApplicationEnabledState::Disabled => "disabled",
                ApplicationEnabledState::DisabledByUser => "disabledByUser",
                ApplicationEnabledState::DisabledUntilUsed => "disabledUntilUsed",
                ApplicationEnabledState::Unknown => "unknown",
            },
            installer_package: application.installer_package.into(),
            first_install_time: application.first_install_time.into(),
            last_update_time: application.last_update_time.into(),
            launcher_visibility: match application.launcher_visibility {
                LauncherVisibility::Visible => "visible",
                LauncherVisibility::NotVisible => "notVisible",
                LauncherVisibility::Unknown => "unknown",
                LauncherVisibility::Unsupported => "unsupported",
            },
        }
    }
}

impl From<ApplicationInventory> for ApplicationInventoryDto {
    fn from(inventory: ApplicationInventory) -> Self {
        Self {
            device_id: inventory.device_id.raw(),
            session_revision: inventory.session_revision,
            user: inventory.user.into(),
            applications: inventory.applications.into_iter().map(Into::into).collect(),
            completeness: match inventory.completeness {
                InventoryCompleteness::Complete => "complete",
                InventoryCompleteness::Partial => "partial",
            },
            issues: inventory
                .issues
                .into_iter()
                .map(|issue| match issue {
                    InventoryIssue::PackageDetailsUnavailable => "packageDetailsUnavailable",
                    InventoryIssue::LauncherQueryUnavailable => "launcherQueryUnavailable",
                    InventoryIssue::PackageManagerVisibilityMayBeLimited => {
                        "packageManagerVisibilityMayBeLimited"
                    }
                })
                .collect(),
        }
    }
}

impl From<ApplicationApkMetadata> for ApplicationApkMetadataDto {
    fn from(metadata: ApplicationApkMetadata) -> Self {
        Self {
            device_id: metadata.device_id.raw(),
            session_revision: metadata.session_revision,
            user_id: metadata.user_id.raw(),
            package_id: metadata.package_id,
            selected_locale: metadata.selected_locale,
            labels: metadata
                .labels
                .into_iter()
                .map(|label| LocalizedApplicationLabelDto {
                    locale: label.locale,
                    state: match label.state {
                        ApplicationLabelState::Available => "available",
                        ApplicationLabelState::Missing => "missing",
                        ApplicationLabelState::Blank => "blank",
                        ApplicationLabelState::WhitespaceOnly => "whitespaceOnly",
                        ApplicationLabelState::Unavailable => "unavailable",
                        ApplicationLabelState::Unsupported => "unsupported",
                        ApplicationLabelState::Unknown => "unknown",
                    },
                    value: label.value,
                })
                .collect(),
            icon: ApplicationIconMetadataDto {
                state: match metadata.icon.state {
                    ApplicationIconState::Available => "available",
                    ApplicationIconState::Missing => "missing",
                    ApplicationIconState::FullyTransparent => "fullyTransparent",
                    ApplicationIconState::Unavailable => "unavailable",
                    ApplicationIconState::Unsupported => "unsupported",
                    ApplicationIconState::Unknown => "unknown",
                },
                adaptive: metadata.icon.adaptive,
                data_url: metadata.icon.data_url,
            },
            manifest: ApplicationManifestMetadataDto {
                package_id: metadata.manifest.package_id.into(),
                version_name: metadata.manifest.version_name.into(),
                version_code: map_observation(metadata.manifest.version_code, |value| {
                    value.to_string()
                }),
                minimum_sdk: metadata.manifest.minimum_sdk.into(),
                target_sdk: metadata.manifest.target_sdk.into(),
                split_names: metadata.manifest.split_names,
            },
            signing_certificates: map_observation(metadata.signing_certificates, |certificates| {
                certificates
                    .into_iter()
                    .map(|certificate| SigningCertificateMetadataDto {
                        scheme: certificate.scheme,
                        subject: certificate.subject,
                        issuer: certificate.issuer,
                        valid_from: certificate.valid_from,
                        valid_until: certificate.valid_until,
                        sha256_fingerprint: certificate.sha256_fingerprint,
                    })
                    .collect()
            }),
            transferred_bytes: metadata.transferred_bytes,
            peak_staging_bytes: metadata.peak_staging_bytes,
            warnings: metadata
                .warnings
                .into_iter()
                .map(
                    |warning: ApplicationMetadataWarning| ApplicationMetadataWarningDto {
                        code: match warning.code {
                            ApplicationMetadataWarningCode::IconResourceOutputLimit => {
                                "iconResourceOutputLimit"
                            }
                            ApplicationMetadataWarningCode::IconResourceScanLimit => {
                                "iconResourceScanLimit"
                            }
                            ApplicationMetadataWarningCode::IconAssetLimit => "iconAssetLimit",
                            ApplicationMetadataWarningCode::IconFrameworkResourceUnavailable => {
                                "iconFrameworkResourceUnavailable"
                            }
                            ApplicationMetadataWarningCode::IconResourceFormatUnsupported => {
                                "iconResourceFormatUnsupported"
                            }
                            ApplicationMetadataWarningCode::IconAssetUnavailable => {
                                "iconAssetUnavailable"
                            }
                        },
                        observed: warning.observed,
                        limit: warning.limit,
                    },
                )
                .collect(),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ApplicationPermissionReportDto {
    device_id: u64,
    session_revision: u64,
    user_id: u32,
    package_id: String,
    permissions: ObservationDto<Vec<ApplicationPermissionDto>>,
    app_ops: ObservationDto<Vec<ApplicationAppOpDto>>,
    special_access: Vec<SpecialAccessObservationDto>,
    completeness: &'static str,
    issues: Vec<&'static str>,
    diagnostics: Vec<PermissionProbeDiagnosticDto>,
    limitations: Vec<&'static str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PermissionProbeDiagnosticDto {
    operation: &'static str,
    outcome: &'static str,
    response_bytes: Option<usize>,
    max_output_bytes: usize,
    malformed_rows: usize,
    ambiguous_rows: usize,
}

impl From<PermissionProbeDiagnostic> for PermissionProbeDiagnosticDto {
    fn from(diagnostic: PermissionProbeDiagnostic) -> Self {
        Self {
            operation: permission_probe_operation_name(diagnostic.operation),
            outcome: permission_probe_outcome_name(diagnostic.outcome),
            response_bytes: diagnostic.response_bytes,
            max_output_bytes: diagnostic.max_output_bytes,
            malformed_rows: diagnostic.malformed_rows,
            ambiguous_rows: diagnostic.ambiguous_rows,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ApplicationPermissionDto {
    identifier: String,
    request_state: &'static str,
    grant_state: &'static str,
    evidence: Vec<PermissionEvidenceDto>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ApplicationAppOpDto {
    identifier: String,
    mode: &'static str,
    scope: &'static str,
    evidence: PermissionEvidenceDto,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PermissionEvidenceDto {
    source: &'static str,
    scope: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SpecialAccessObservationDto {
    kind: &'static str,
    declared: ObservationDto<bool>,
    state: ObservationDto<&'static str>,
    app_op: ObservationDto<&'static str>,
    declared_components: ObservationDto<Vec<String>>,
    active_components: ObservationDto<Vec<String>>,
    evidence: Vec<PermissionEvidenceDto>,
}

impl From<ApplicationPermissionReport> for ApplicationPermissionReportDto {
    fn from(report: ApplicationPermissionReport) -> Self {
        Self {
            device_id: report.device_id.raw(),
            session_revision: report.session_revision,
            user_id: report.user_id.raw(),
            package_id: report.package_id,
            permissions: map_observation(report.permissions, |permissions| {
                permissions.into_iter().map(Into::into).collect()
            }),
            app_ops: map_observation(report.app_ops, |operations| {
                operations.into_iter().map(Into::into).collect()
            }),
            special_access: report.special_access.into_iter().map(Into::into).collect(),
            completeness: match report.completeness {
                PermissionReportCompleteness::Complete => "complete",
                PermissionReportCompleteness::Partial => "partial",
            },
            issues: report
                .issues
                .into_iter()
                .map(permission_issue_name)
                .collect(),
            diagnostics: report.diagnostics.into_iter().map(Into::into).collect(),
            limitations: report
                .limitations
                .into_iter()
                .map(permission_limitation_name)
                .collect(),
        }
    }
}

impl From<ApplicationPermission> for ApplicationPermissionDto {
    fn from(permission: ApplicationPermission) -> Self {
        Self {
            identifier: permission.identifier,
            request_state: match permission.request_state {
                PermissionRequestState::Requested => "requested",
                PermissionRequestState::NotRequested => "notRequested",
                PermissionRequestState::Unavailable => "unavailable",
                PermissionRequestState::Unsupported => "unsupported",
                PermissionRequestState::Unknown => "unknown",
            },
            grant_state: match permission.grant_state {
                PermissionGrantState::Granted => "granted",
                PermissionGrantState::Denied => "denied",
                PermissionGrantState::NotApplicable => "notApplicable",
                PermissionGrantState::Unavailable => "unavailable",
                PermissionGrantState::Unsupported => "unsupported",
                PermissionGrantState::Unknown => "unknown",
            },
            evidence: permission.evidence.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<ApplicationAppOp> for ApplicationAppOpDto {
    fn from(operation: ApplicationAppOp) -> Self {
        Self {
            identifier: operation.identifier,
            mode: app_ops_mode_name(operation.mode),
            scope: evidence_scope_name(operation.scope),
            evidence: operation.evidence.into(),
        }
    }
}

impl From<PermissionEvidence> for PermissionEvidenceDto {
    fn from(evidence: PermissionEvidence) -> Self {
        Self {
            source: evidence_source_name(evidence.source),
            scope: evidence_scope_name(evidence.scope),
        }
    }
}

impl From<SpecialAccessObservation> for SpecialAccessObservationDto {
    fn from(access: SpecialAccessObservation) -> Self {
        Self {
            kind: match access.kind {
                SpecialAccessKind::Overlay => "overlay",
                SpecialAccessKind::Accessibility => "accessibility",
                SpecialAccessKind::DeviceAdministrator => "deviceAdministrator",
                SpecialAccessKind::NotificationListener => "notificationListener",
                SpecialAccessKind::UsageAccess => "usageAccess",
                SpecialAccessKind::UnknownApplicationInstall => "unknownApplicationInstall",
                SpecialAccessKind::Vpn => "vpn",
                SpecialAccessKind::BatteryOptimizationExemption => "batteryOptimizationExemption",
            },
            declared: access.declared.into(),
            state: map_observation(access.state, special_access_state_name),
            app_op: map_observation(access.app_op, app_ops_mode_name),
            declared_components: access.declared_components.into(),
            active_components: access.active_components.into(),
            evidence: access.evidence.into_iter().map(Into::into).collect(),
        }
    }
}

fn app_ops_mode_name(mode: AppOpsMode) -> &'static str {
    match mode {
        AppOpsMode::Allowed => "allowed",
        AppOpsMode::Ignored => "ignored",
        AppOpsMode::Errored => "errored",
        AppOpsMode::Default => "default",
        AppOpsMode::Foreground => "foreground",
        AppOpsMode::Ask => "ask",
        AppOpsMode::Unknown => "unknown",
    }
}

fn special_access_state_name(state: SpecialAccessState) -> &'static str {
    match state {
        SpecialAccessState::Enabled => "enabled",
        SpecialAccessState::NotEnabled => "notEnabled",
        SpecialAccessState::Denied => "denied",
        SpecialAccessState::ForegroundOnly => "foregroundOnly",
        SpecialAccessState::DefaultMode => "defaultMode",
        SpecialAccessState::Configured => "configured",
        SpecialAccessState::NotConfigured => "notConfigured",
        SpecialAccessState::Exempt => "exempt",
        SpecialAccessState::NotExempt => "notExempt",
    }
}

fn evidence_source_name(source: PermissionEvidenceSource) -> &'static str {
    match source {
        PermissionEvidenceSource::PackageManagerPackageDump => "packageManagerPackageDump",
        PermissionEvidenceSource::PackageManagerRequestedPermissions => {
            "packageManagerRequestedPermissions"
        }
        PermissionEvidenceSource::PackageManagerInstallPermissions => {
            "packageManagerInstallPermissions"
        }
        PermissionEvidenceSource::PackageManagerRuntimePermissions => {
            "packageManagerRuntimePermissions"
        }
        PermissionEvidenceSource::AppOpsShell => "appOpsShell",
        PermissionEvidenceSource::AccessibilitySettings => "accessibilitySettings",
        PermissionEvidenceSource::NotificationListenerSettings => "notificationListenerSettings",
        PermissionEvidenceSource::AlwaysOnVpnSettings => "alwaysOnVpnSettings",
        PermissionEvidenceSource::DevicePolicyManager => "devicePolicyManager",
        PermissionEvidenceSource::DeviceIdleController => "deviceIdleController",
    }
}

fn evidence_scope_name(scope: PermissionEvidenceScope) -> &'static str {
    match scope {
        PermissionEvidenceScope::Package => "package",
        PermissionEvidenceScope::SelectedProfile => "selectedProfile",
        PermissionEvidenceScope::ApplicationUid => "applicationUid",
        PermissionEvidenceScope::DeviceWide => "deviceWide",
    }
}

fn permission_issue_name(issue: PermissionIssue) -> &'static str {
    match issue {
        PermissionIssue::PackagePermissionDataUnavailable => "packagePermissionDataUnavailable",
        PermissionIssue::PackagePermissionDataMalformed => "packagePermissionDataMalformed",
        PermissionIssue::RuntimePermissionDataUnavailable => "runtimePermissionDataUnavailable",
        PermissionIssue::AppOpsUnavailable => "appOpsUnavailable",
        PermissionIssue::AppOpsMalformed => "appOpsMalformed",
        PermissionIssue::AppOpsAmbiguousRows => "appOpsAmbiguousRows",
        PermissionIssue::AppOpsUnsupported => "appOpsUnsupported",
        PermissionIssue::AccessibilitySettingsUnavailable => "accessibilitySettingsUnavailable",
        PermissionIssue::AccessibilitySettingsMalformed => "accessibilitySettingsMalformed",
        PermissionIssue::NotificationListenerSettingsUnavailable => {
            "notificationListenerSettingsUnavailable"
        }
        PermissionIssue::NotificationListenerSettingsMalformed => {
            "notificationListenerSettingsMalformed"
        }
        PermissionIssue::AlwaysOnVpnSettingUnavailable => "alwaysOnVpnSettingUnavailable",
        PermissionIssue::AlwaysOnVpnSettingMalformed => "alwaysOnVpnSettingMalformed",
        PermissionIssue::DevicePolicyDataUnavailable => "devicePolicyDataUnavailable",
        PermissionIssue::DevicePolicyDataMalformed => "devicePolicyDataMalformed",
        PermissionIssue::BatteryOptimizationDataUnavailable => "batteryOptimizationDataUnavailable",
        PermissionIssue::BatteryOptimizationDataMalformed => "batteryOptimizationDataMalformed",
        PermissionIssue::PlatformOutputUnsupported => "platformOutputUnsupported",
        PermissionIssue::ResponseFormatUnsupported => "responseFormatUnsupported",
        PermissionIssue::ProbeTimedOut => "probeTimedOut",
        PermissionIssue::ResponseLimitReached => "responseLimitReached",
    }
}

fn permission_probe_operation_name(operation: PermissionProbeOperation) -> &'static str {
    match operation {
        PermissionProbeOperation::PackagePermissionDump => "packagePermissionDump",
        PermissionProbeOperation::AppOpsQuery => "appOpsQuery",
        PermissionProbeOperation::AccessibilitySetting => "accessibilitySetting",
        PermissionProbeOperation::NotificationListenerSetting => "notificationListenerSetting",
        PermissionProbeOperation::DevicePolicyDump => "devicePolicyDump",
        PermissionProbeOperation::AlwaysOnVpnSetting => "alwaysOnVpnSetting",
        PermissionProbeOperation::DeviceIdleDump => "deviceIdleDump",
    }
}

fn permission_probe_outcome_name(outcome: PermissionProbeOutcome) -> &'static str {
    match outcome {
        PermissionProbeOutcome::Available => "available",
        PermissionProbeOutcome::PartiallyParsed => "partiallyParsed",
        PermissionProbeOutcome::Unavailable => "unavailable",
        PermissionProbeOutcome::Unsupported => "unsupported",
        PermissionProbeOutcome::UnsupportedFormat => "unsupportedFormat",
        PermissionProbeOutcome::Malformed => "malformed",
        PermissionProbeOutcome::ResponseLimitExceeded => "responseLimitExceeded",
        PermissionProbeOutcome::ResultLimitExceeded => "resultLimitExceeded",
        PermissionProbeOutcome::TimedOut => "timedOut",
    }
}

fn permission_limitation_name(limitation: PermissionReportLimitation) -> &'static str {
    match limitation {
        PermissionReportLimitation::AndroidTextOutputVariesByVersionAndOem => {
            "androidTextOutputVariesByVersionAndOem"
        }
        PermissionReportLimitation::SpecialServiceDeclarationMayBeUnobservable => {
            "specialServiceDeclarationMayBeUnobservable"
        }
        PermissionReportLimitation::AppOpsMayBeSharedByUid => "appOpsMayBeSharedByUid",
        PermissionReportLimitation::BatteryOptimizationListIsDeviceWide => {
            "batteryOptimizationListIsDeviceWide"
        }
        PermissionReportLimitation::AlwaysOnVpnConfigurationDoesNotProveActiveTunnel => {
            "alwaysOnVpnConfigurationDoesNotProveActiveTunnel"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::OperationRegistry;
    use sairtrace_core::device::DeviceErrorCode;

    #[test]
    fn operation_registry_only_accepts_bounded_identifiers_and_cancels_matching_work() {
        let mut registry = OperationRegistry::default();
        assert_eq!(
            registry.begin("../adb shell").expect_err("unsafe id").code,
            DeviceErrorCode::InvalidOperationId
        );
        let token = registry.begin("ui-refresh-1").expect("safe id");
        assert!(registry.cancel("ui-refresh-1").expect("cancel"));
        assert!(token.is_cancelled());
        assert_eq!(
            registry
                .begin("ui-refresh-1")
                .expect_err("duplicate id")
                .code,
            DeviceErrorCode::InvalidOperationId
        );
        registry.finish("ui-refresh-1");
        assert!(!registry.cancel("ui-refresh-1").expect("finished operation"));
    }
}
