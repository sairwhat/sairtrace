//! Read-only development verifier for the authorized Samsung Galaxy A71.
//!
//! This example deliberately selects only a ready USB session whose model
//! identity is SM-A715F and whose Android release/API match 13/33. It prints
//! aggregate coverage only; no serial, transport ID, package ID, or ADB output
//! is written to stdout. It has no mutation command path.

use sairtrace_adb::AdbDeviceService;
use sairtrace_core::{
    application::AndroidUserId,
    detection::{ApplicationClassification, ScanDataSource, ScanStrategy, run_scan},
    device::{
        CancellationToken, DeviceError, DeviceService, DeviceState, DeviceTransport, MetadataField,
    },
};
use std::collections::BTreeMap;

fn main() {
    if let Err(message) = run() {
        eprintln!("{message}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let service = AdbDeviceService::new();
    let cancellation = CancellationToken::new();
    let snapshot = service.refresh(&cancellation).map_err(safe_error)?;
    let candidates: Vec<_> = snapshot
        .devices
        .iter()
        .filter(|device| {
            device.state == DeviceState::Ready
                && device.transport == DeviceTransport::Usb
                && device.model_hint.as_deref().is_some_and(is_a71_model)
                && device
                    .product_hint
                    .as_deref()
                    .is_some_and(|product| product.to_ascii_lowercase().contains("a71"))
        })
        .collect();
    if candidates.len() != 1 {
        let observed = snapshot
            .devices
            .iter()
            .map(|device| {
                format!(
                    "state={:?} transport={:?} model={} product={}",
                    device.state,
                    device.transport,
                    device.model_hint.as_deref().unwrap_or("unavailable"),
                    device.product_hint.as_deref().unwrap_or("unavailable")
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        return Err(format!(
            "Expected exactly one ready authorized Galaxy A71 USB session; found {} of {} connected devices. No device was selected. Safe hints: {observed}",
            candidates.len(),
            snapshot.devices.len()
        ));
    }

    let selected = service
        .select(candidates[0].id, snapshot.revision, true)
        .map_err(safe_error)?;
    let metadata = service
        .read_selected_metadata(&cancellation)
        .map_err(safe_error)?;
    let model = field(&metadata.model).unwrap_or_default();
    let release = field(&metadata.android_release).unwrap_or_default();
    let api = field(&metadata.api_level).unwrap_or_default();
    if !is_a71_model(model) || release != "13" || api != "33" {
        return Err("The selected USB session did not report the expected A71 / Android 13 identity. No scan was run.".to_owned());
    }
    println!(
        "target=authorized Galaxy A71 / Android 13; serial and transport identifiers redacted"
    );

    let _selection_lease = service.lock_scan_selection().map_err(safe_error)?;
    let strategies = match std::env::args().nth(1).as_deref() {
        None => vec![ScanStrategy::Quick, ScanStrategy::Smart, ScanStrategy::Deep],
        Some("quick") => vec![ScanStrategy::Quick],
        Some("smart") => vec![ScanStrategy::Smart],
        Some("deep") => vec![ScanStrategy::Deep],
        Some(_) => return Err("Choose one supported strategy: quick, smart, or deep.".to_owned()),
    };
    for strategy in strategies {
        let report = run_scan(
            &service as &dyn ScanDataSource,
            selected.device_id,
            selected.revision,
            AndroidUserId::from_raw(0),
            strategy,
            &CancellationToken::new(),
            |progress| {
                println!(
                    "strategy={strategy:?} stage={:?} completed={}/{} apkBytes={}",
                    progress.stage, progress.completed, progress.total, progress.apk_transfer_bytes
                );
            },
        )
        .map_err(safe_error)?;
        let mut classifications = BTreeMap::new();
        for application in &report.applications {
            let label = match application.classification {
                ApplicationClassification::NoConcerningFindings => "noConcerningFindings",
                ApplicationClassification::ReviewSuggested => "reviewSuggested",
                ApplicationClassification::ElevatedConcern => "elevatedConcern",
                ApplicationClassification::HighConcern => "highConcern",
                ApplicationClassification::InsufficientEvidence => "insufficientEvidence",
                ApplicationClassification::NotInspected => "notInspected",
            };
            *classifications.entry(label).or_insert(0usize) += 1;
        }
        let mut rules = BTreeMap::new();
        for (_, finding) in &report.findings {
            *rules.entry(finding.rule_id).or_insert(0usize) += 1;
        }
        let mut metadata_errors: BTreeMap<String, usize> = BTreeMap::new();
        let mut permission_errors: BTreeMap<String, usize> = BTreeMap::new();
        let mut metadata_states: BTreeMap<String, usize> = BTreeMap::new();
        let mut permission_states: BTreeMap<String, usize> = BTreeMap::new();
        let mut metadata_skips: BTreeMap<String, usize> = BTreeMap::new();
        for application in &report.applications {
            if let Some(error) = application.metadata_error {
                bump(&mut metadata_errors, &format!("{error:?}"));
            }
            if let Some(error) = application.permission_error {
                bump(&mut permission_errors, &format!("{error:?}"));
            }
            bump(
                &mut metadata_states,
                &format!("{:?}", application.metadata_state),
            );
            bump(
                &mut permission_states,
                &format!("{:?}", application.permission_state),
            );
            if let Some(reason) = application.metadata_skip_reason {
                bump(&mut metadata_skips, &format!("{reason:?}"));
            }
        }
        println!(
            "RESULT strategy={strategy:?} completion={:?} applications={} permissionInspections={} metadataInspections={} metadataTriage={} metadataSample={} partialApplications={} failedSections={} skippedSections={} uninspectedApplications={} apkTransferBytes={} peakStagingBytes={} elapsedMilliseconds={} findings={} classifications={classifications:?} ruleCounts={rules:?} metadataErrors={metadata_errors:?} permissionErrors={permission_errors:?} metadataStates={metadata_states:?} permissionStates={permission_states:?} metadataSkips={metadata_skips:?}",
            report.completion,
            report.coverage.total_applications,
            report.coverage.permission_inspected,
            report.coverage.metadata_inspected,
            report.coverage.metadata_triage_inspected,
            report.coverage.metadata_coverage_sampled,
            report.coverage.partial_applications,
            report.coverage.failed_sections,
            report.coverage.skipped_sections,
            report.coverage.uninspected_applications,
            report.coverage.apk_transfer_bytes,
            report.coverage.peak_staging_bytes,
            report.coverage.elapsed_milliseconds,
            report.findings.len(),
        );
    }
    Ok(())
}

fn bump(counts: &mut BTreeMap<String, usize>, value: &str) {
    *counts.entry(value.to_owned()).or_insert(0) += 1;
}

fn field(field: &MetadataField) -> Option<&str> {
    match field {
        MetadataField::Available(value) => Some(value),
        MetadataField::Unavailable(_) => None,
    }
}

fn safe_error(error: DeviceError) -> String {
    error.safe_message().to_owned()
}

fn is_a71_model(value: &str) -> bool {
    value
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .contains("SMA715F")
}
