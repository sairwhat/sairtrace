import { Channel, invoke } from "@tauri-apps/api/core";
import type { DeviceDiagnostic } from "./deviceApi";

export type ScanStrategy = "quick" | "smart" | "deep";
export type ScanSectionState =
  | "available"
  | "partial"
  | "unavailable"
  | "unsupported"
  | "failed"
  | "skipped"
  | "stale"
  | "cancelled";
export type ApplicationClassification =
  | "noConcerningFindings"
  | "reviewSuggested"
  | "elevatedConcern"
  | "highConcern"
  | "insufficientEvidence"
  | "notInspected";

export type EvidenceFact = {
  code: string;
  value: string;
  provenance: {
    source: string;
    collectionState: string;
    reliability: "direct" | "derived" | "conflicting" | "unknown";
    freshness: "fresh" | "stale" | "unknown";
    observedAtUnixMs: number | null;
  };
};

export type DetectionFinding = {
  ruleId: string;
  concern: "reviewSuggested" | "elevatedConcern" | "highConcern";
  evidenceConfidence: "limited" | "moderate" | "strong";
  interpretation: "confirmedObservation" | "inferredConcern";
  title: string;
  explanation: string;
  supportingEvidence: EvidenceFact[];
  contextEvidence: EvidenceFact[];
  counterEvidence: EvidenceFact[];
  limitations: string[];
};

export type PackageFinding = { packageId: string; finding: DetectionFinding };

export type ApplicationScanResult = {
  packageId: string;
  applicationKind: "system" | "updatedSystem" | "thirdParty" | "unknown";
  classification: ApplicationClassification;
  metadataState: ScanSectionState;
  permissionState: ScanSectionState;
  metadataSkipReason: string | null;
  permissionSkipReason: string | null;
  metadataError: string | null;
  permissionError: string | null;
  metadataDiagnostic: DeviceDiagnostic | null;
  permissionDiagnostic: DeviceDiagnostic | null;
  findings: DetectionFinding[];
  evidence: EvidenceFact[];
  limitations: string[];
};

export type ScanBudgets = {
  maxPermissionInspections: number;
  maxMetadataInspections: number;
  maxApkTransferBytes: number;
  maxStagingBytes: number;
  maxDurationMilliseconds: number;
  maxConcurrentOperations: number;
};

export type ScanCoverage = {
  inventoryComplete: boolean;
  totalApplications: number;
  permissionInspected: number;
  metadataInspected: number;
  metadataSizeEstimates: number;
  metadataDeferredForTransferBudget: number;
  metadataTriageInspected: number;
  metadataCoverageSampled: number;
  partialApplications: number;
  failedSections: number;
  skippedSections: number;
  uninspectedApplications: number;
  apkTransferBytes: number;
  peakStagingBytes: number;
  maxConcurrentOperations: number;
  elapsedMilliseconds: number;
  budget: ScanBudgets;
};

export type ThreatScanReport = {
  deviceId: number;
  sessionRevision: number;
  userId: number;
  strategy: ScanStrategy;
  completion: "complete" | "partial" | "cancelled";
  coverage: ScanCoverage;
  applications: ApplicationScanResult[];
  findings: PackageFinding[];
  generatedAtUnixMs: number;
};

export type ThreatScanProgress = {
  operationId: string;
  deviceId: number;
  sessionRevision: number;
  userId: number;
  strategy: ScanStrategy;
  stage: "inventory" | "permissionInspection" | "metadataInspection" | "finalizing";
  completed: number;
  total: number;
  currentPackageId: string | null;
  newlyObservedFindings: PackageFinding[];
  apkTransferBytes: number;
};

export async function runThreatScan(
  operationId: string,
  deviceId: number,
  sessionRevision: number,
  userId: number,
  strategy: ScanStrategy,
  onProgress: (progress: ThreatScanProgress) => void,
): Promise<ThreatScanReport> {
  const progressChannel = new Channel<ThreatScanProgress>();
  progressChannel.onmessage = onProgress;
  return invoke<ThreatScanReport>("run_threat_scan", {
    onProgress: progressChannel,
    request: { operationId, deviceId, sessionRevision, userId, strategy },
  });
}
