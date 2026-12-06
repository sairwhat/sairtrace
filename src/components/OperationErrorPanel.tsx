import { useState } from "react";
import type { DeviceApiError, DeviceDiagnostic, DeviceOperation, DeviceOperationStage, RetryAdvice } from "../deviceApi";

type ViewingMode = "simple" | "advanced";

export function OperationErrorPanel({ error, mode }: { error: DeviceApiError; mode: ViewingMode }) {
  const [copied, setCopied] = useState(false);
  const diagnostic = error.diagnostic;
  const retryText = retryDescription(diagnostic?.retryAdvice ?? "unknown");

  return (
    <section className="operation-error" aria-label="Operation error" role="alert">
      <div className="operation-error-mark" aria-hidden="true">!</div>
      <div className="operation-error-content">
        <h3>Could not complete this step</h3>
        <p>{error.message}</p>
        <div className="operation-error-guidance">
          <span><strong>Next step:</strong> {retryText}</span>
          <span>
            <strong>Other results:</strong> {diagnostic?.partialResultsAvailable
              ? "Completed sections remain available."
              : "No new results were returned for this operation."}
          </span>
        </div>
        {mode === "advanced" ? (
          <details className="operation-error-details">
            <summary>Technical diagnostics</summary>
            {diagnostic ? (
              <>
                <dl>
                  <div><dt>Error code</dt><dd><code>{diagnostic.code}</code></dd></div>
                  <div><dt>Operation</dt><dd><code>{diagnostic.operation}</code><small>{operationLabel(diagnostic.operation)}</small></dd></div>
                  <div><dt>Stage</dt><dd><code>{diagnostic.stage}</code><small>{stageLabel(diagnostic.stage)}</small></dd></div>
                  <div><dt>Retry guidance</dt><dd><code>{diagnostic.retryAdvice}</code></dd></div>
                  {diagnostic.outputStream ? <div><dt>Output stream</dt><dd><code>{diagnostic.outputStream}</code></dd></div> : null}
                  {diagnostic.observedBytes !== undefined && diagnostic.limitBytes !== undefined ? (
                    <div><dt>Observed / limit</dt><dd><code>{diagnostic.observedBytes.toLocaleString()} / {diagnostic.limitBytes.toLocaleString()} bytes</code><small>{formatBytes(diagnostic.observedBytes)} / {formatBytes(diagnostic.limitBytes)}</small></dd></div>
                  ) : null}
                  {diagnostic.exitCode !== undefined ? <div><dt>Process exit status</dt><dd><code>{diagnostic.exitCode}</code></dd></div> : null}
                  {diagnostic.technicalDetail ? <div><dt>Technical category</dt><dd><code>{diagnostic.technicalDetail}</code></dd></div> : null}
                </dl>
                <button className="button-tertiary" type="button" onClick={() => void copyDiagnostic(diagnostic, setCopied)}>
                  {copied ? "Copied" : "Copy sanitized diagnostics"}
                </button>
                <span className="sr-only" aria-live="polite">{copied ? "Diagnostics copied." : ""}</span>
              </>
            ) : (
              <p>No structured native diagnostic was returned. Restart the updated application and try once more.</p>
            )}
          </details>
        ) : null}
      </div>
    </section>
  );
}

function retryDescription(advice: RetryAdvice): string {
  const guidance: Record<RetryAdvice, string> = {
    afterSetup: "Finish the Android tool setup shown here, then retry.",
    afterReconnect: "Check that the selected device is still connected and authorized, then retry once.",
    afterRefresh: "Refresh the affected profile or application inventory before retrying.",
    afterDeviceReady: "Unlock the phone and approve USB debugging, then retry.",
    afterSelection: "Select the currently connected device again before retrying.",
    whenIdle: "Wait for the active operation to finish, or cancel it before retrying.",
    afterToolUpdate: "Update the named Android SDK tool before retrying.",
    notRecommended: "Repeated retries are unlikely to help. Retry after the input, tool, or device state changes.",
    unknown: "Review the details first. Retry only if the device or setup state has changed.",
  };
  return guidance[advice];
}

function operationLabel(operation: DeviceOperation): string {
  const labels: Record<DeviceOperation, string> = {
    deviceDiscovery: "Device discovery",
    deviceMetadata: "Device metadata",
    profileListing: "Android profile listing",
    inventoryRead: "Application inventory",
    permissionInspection: "Permission inspection",
    apkMetadataExtraction: "APK metadata extraction",
    threatScan: "Threat scan",
    deviceRequest: "Device request",
    listUsers: "ADB list users",
    listPackages: "ADB list packages",
    listPackagesWithInstallerMetadata: "ADB list packages with installer metadata",
    dumpPackages: "ADB package details",
    queryLaunchers: "ADB launcher query",
    resolveApkPaths: "ADB APK path lookup",
    estimateApkSize: "ADB APK size estimate",
    readApk: "ADB APK read",
    dumpApplicationPermissions: "ADB permission details",
    readApplicationAppOps: "ADB AppOps query",
    readSecureSetting: "ADB secure setting query",
    dumpDevicePolicy: "ADB device policy query",
    dumpDeviceIdle: "ADB device idle query",
  };
  return labels[operation];
}

function stageLabel(stage: DeviceOperationStage): string {
  const labels: Record<DeviceOperationStage, string> = {
    deviceDiscovery: "Device discovery",
    deviceMetadata: "Device metadata retrieval",
    profileListing: "Profile listing",
    inventoryRead: "Inventory read",
    permissionInspection: "Permission inspection",
    apkMetadataExtraction: "APK metadata extraction",
    scanPreflight: "Scan preflight",
    scanInventory: "Scan inventory",
    scanPermissionInspection: "Scan permission inspection",
    scanMetadataInspection: "Scan metadata inspection",
    scanSessionValidation: "Scan session validation",
  };
  return labels[stage];
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

async function copyDiagnostic(diagnostic: DeviceDiagnostic, setCopied: (value: boolean) => void): Promise<void> {
  const lines = [
    `Code: ${diagnostic.code}`,
    `Operation: ${operationLabel(diagnostic.operation)}`,
    `Stage: ${stageLabel(diagnostic.stage)}`,
    `Retry guidance: ${diagnostic.retryAdvice}`,
    `Partial results available: ${diagnostic.partialResultsAvailable ? "yes" : "no"}`,
  ];
  if (diagnostic.outputStream) lines.push(`Output stream: ${diagnostic.outputStream}`);
  if (diagnostic.observedBytes !== undefined) lines.push(`Observed bytes: ${diagnostic.observedBytes}`);
  if (diagnostic.limitBytes !== undefined) lines.push(`Limit bytes: ${diagnostic.limitBytes}`);
  if (diagnostic.exitCode !== undefined) lines.push(`Process exit status: ${diagnostic.exitCode}`);
  if (diagnostic.technicalDetail) lines.push(`Technical category: ${diagnostic.technicalDetail}`);

  try {
    const text = lines.join("\n");
    if (window.navigator.clipboard?.writeText) {
      await window.navigator.clipboard.writeText(text);
    } else {
      const input = document.createElement("textarea");
      input.value = text;
      input.setAttribute("readonly", "");
      input.style.position = "fixed";
      input.style.opacity = "0";
      document.body.appendChild(input);
      input.select();
      const copied = document.execCommand("copy");
      input.remove();
      if (!copied) throw new Error("Clipboard is unavailable.");
    }
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1800);
  } catch {
    setCopied(false);
  }
}
