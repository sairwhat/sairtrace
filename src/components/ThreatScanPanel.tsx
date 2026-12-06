import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  runThreatScan,
  type ApplicationClassification,
  type ApplicationScanResult,
  type DetectionFinding,
  type PackageFinding,
  type ScanStrategy,
  type ThreatScanProgress,
  type ThreatScanReport,
} from "../detectionApi";
import { cancelDeviceOperation, DeviceApiError, isDesktopShell, toDeviceApiError } from "../deviceApi";
import { listApplicationUsers, type AndroidUser, type ApplicationUsersSnapshot } from "../applicationApi";
import { OperationErrorPanel } from "./OperationErrorPanel";
import { StatePanel } from "./StatePanel";
import { Badge } from "./ui/badge";
import { Button } from "./ui/button";
import { Input } from "./ui/input";
import { SelectControl } from "./ui/select";

type ViewingMode = "simple" | "advanced";
type ClassificationFilter = "all" | ApplicationClassification;
const PAGE_SIZE = 50;

export function ThreatScanPanel({
  deviceId,
  sessionRevision,
  mode,
  defaultStrategy = "smart",
  onReport,
  onInspectPackage,
}: {
  deviceId: number | null;
  sessionRevision: number | null;
  mode: ViewingMode;
  defaultStrategy?: ScanStrategy;
  onReport?: (report: ThreatScanReport) => void;
  onInspectPackage?: (packageId: string) => void;
}) {
  const sessionKey = deviceId !== null && sessionRevision !== null
    ? `${deviceId}:${sessionRevision}`
    : "none";
  const sessionKeyRef = useRef(sessionKey);
  sessionKeyRef.current = sessionKey;
  const [users, setUsers] = useState<AndroidUser[]>([]);
  const [userId, setUserId] = useState<number | null>(null);
  const [loadingProfiles, setLoadingProfiles] = useState(false);
  const [strategy, setStrategy] = useState<ScanStrategy>(defaultStrategy);
  const [report, setReport] = useState<ThreatScanReport | null>(null);
  const [progress, setProgress] = useState<ThreatScanProgress | null>(null);
  const [liveFindings, setLiveFindings] = useState<PackageFinding[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<DeviceApiError | null>(null);
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<ClassificationFilter>("all");
  const [visibleCount, setVisibleCount] = useState(PAGE_SIZE);
  const [scanStartedAt, setScanStartedAt] = useState<number | null>(null);
  const [clockNow, setClockNow] = useState(Date.now());
  const activeOperation = useRef<string | null>(null);
  const sequence = useRef(0);
  const makeOperationId = useCallback((prefix: string) => {
    sequence.current += 1;
    return `threat-${prefix}-${Date.now()}-${sequence.current}`;
  }, []);

  useEffect(() => {
    setReport(null);
    setProgress(null);
    setLiveFindings([]);
    setBusy(false);
    setError(null);
    const operationId = activeOperation.current;
    activeOperation.current = null;
    if (operationId) void cancelDeviceOperation(operationId).catch(() => undefined);
  }, [sessionKey]);

  useEffect(() => {
    if (!isDesktopShell() || deviceId === null || sessionRevision === null) {
      setUsers([]);
      setUserId(null);
      return;
    }
    let mounted = true;
    const operationId = makeOperationId("profiles");
    setLoadingProfiles(true);
    setError(null);
    void listApplicationUsers(operationId).then((snapshot: ApplicationUsersSnapshot) => {
      if (!mounted || sessionKeyRef.current !== sessionKey) return;
      if (snapshot.deviceId !== deviceId || snapshot.sessionRevision !== sessionRevision) {
        setUsers([]);
        setUserId(null);
        setError(toDeviceApiError({ code: "selectionExpired" }, { operation: "threatScan", stage: "scanPreflight" }));
        return;
      }
      setUsers(snapshot.users);
      setUserId((current) => current !== null && snapshot.users.some((user) => user.id === current)
        ? current
        : snapshot.users.find((user) => user.kind === "primary")?.id ?? snapshot.users[0]?.id ?? null);
    }).catch((cause: unknown) => {
      if (mounted && sessionKeyRef.current === sessionKey) {
        setError(toDeviceApiError(cause, { operation: "profileListing", stage: "profileListing" }));
      }
    }).finally(() => {
      if (mounted && sessionKeyRef.current === sessionKey) setLoadingProfiles(false);
    });
    return () => {
      mounted = false;
      void cancelDeviceOperation(operationId).catch(() => undefined);
    };
    }, [deviceId, makeOperationId, sessionKey, sessionRevision]);

  useEffect(() => () => {
    const operationId = activeOperation.current;
    activeOperation.current = null;
    if (operationId) void cancelDeviceOperation(operationId).catch(() => undefined);
  }, []);

  useEffect(() => {
    if (!busy) return;
    const timer = window.setInterval(() => setClockNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [busy]);

  const run = async () => {
    if (busy || deviceId === null || sessionRevision === null || userId === null || !isDesktopShell()) return;
    const operationId = makeOperationId("scan");
    const requestSession = sessionKey;
    const requestUserId = userId;
    activeOperation.current = operationId;
    const startedAt = Date.now();
    setBusy(true);
    setError(null);
    setReport(null);
    setProgress(null);
    setLiveFindings([]);
    setVisibleCount(PAGE_SIZE);
    setScanStartedAt(startedAt);
    setClockNow(startedAt);
    try {
      const onProgress = (next: ThreatScanProgress) => {
        if (
          activeOperation.current !== operationId ||
          sessionKeyRef.current !== requestSession ||
          next.operationId !== operationId ||
          next.deviceId !== deviceId ||
          next.sessionRevision !== sessionRevision ||
          next.userId !== requestUserId
        ) return;
        setProgress(next);
        if (next.newlyObservedFindings.length) {
          setLiveFindings((current) => mergeFindings(current, next.newlyObservedFindings));
        }
      };
      const result = await runThreatScan(
        operationId,
        deviceId,
        sessionRevision,
        requestUserId,
        strategy,
        onProgress,
      );
      if (sessionKeyRef.current !== requestSession) return;
      if (result.deviceId !== deviceId || result.sessionRevision !== sessionRevision || result.userId !== requestUserId) {
        setError(toDeviceApiError({ code: "selectionExpired" }, { operation: "threatScan", stage: "scanSessionValidation" }));
        setReport(null);
        return;
      }
      setReport(result);
      onReport?.(result);
      setProgress(null);
    } catch (cause) {
      if (sessionKeyRef.current === requestSession) {
        setError(toDeviceApiError(cause, {
          operation: "threatScan",
          stage: "scanPreflight",
          partialResultsAvailable: liveFindings.length > 0,
        }));
        setReport(null);
      }
    } finally {
      if (activeOperation.current === operationId) activeOperation.current = null;
      if (sessionKeyRef.current === requestSession) setBusy(false);
    }
  };

  const cancel = async () => {
    const operationId = activeOperation.current;
    if (!operationId) return;
    try {
      await cancelDeviceOperation(operationId);
    } catch (cause) {
      setError(toDeviceApiError(cause, { operation: "threatScan", stage: "scanPreflight" }));
    }
  };

  const filtered = useMemo(() => {
    if (!report) return [];
    const normalizedQuery = query.trim().toLocaleLowerCase();
    return report.applications.filter((application) => {
      if (filter !== "all" && application.classification !== filter) return false;
      if (!normalizedQuery) return true;
      return application.packageId.toLocaleLowerCase().includes(normalizedQuery) ||
        application.findings.some((finding) => finding.title.toLocaleLowerCase().includes(normalizedQuery));
    }).sort((left, right) => {
      const priority = classificationPriority(left.classification) - classificationPriority(right.classification);
      return priority || left.packageId.localeCompare(right.packageId);
    });
  }, [filter, query, report]);

  if (deviceId === null || sessionRevision === null) {
    return (
      <section className="inventory-card" aria-labelledby="threat-scan-title">
        <StatePanel
          description="Select and authorize one device on Overview. Scan evidence is tied to its current connection and Android profile."
          kind="unavailable"
          title="Select an authorized device to scan"
        />
      </section>
    );
  }

  if (!isDesktopShell()) {
    return (
      <section className="inventory-card" aria-labelledby="threat-scan-title">
        <StatePanel
          description="Threat scanning uses the local Rust and ADB services in the installed desktop application. No sample scan is shown in this browser preview."
          kind="unavailable"
          title="Open the SairTrace desktop application to scan"
        />
      </section>
    );
  }

  const live = report?.findings ?? liveFindings;
  const visibleFindings = [...live].sort((left, right) => {
    const concern = concernPriority(left.finding.concern) - concernPriority(right.finding.concern);
    return concern || left.packageId.localeCompare(right.packageId) || left.finding.ruleId.localeCompare(right.finding.ruleId);
  }).slice(0, visibleCount);
  const counts = report ? classificationCounts(report.applications) : null;
  const elapsedMs = busy && scanStartedAt !== null ? Math.max(0, clockNow - scanStartedAt) : 0;

  return (
    <section className="inventory-card threat-scan-card" aria-labelledby="threat-scan-title" aria-busy={busy}>
      <header className="inventory-header">
        <div>
          <h2 id="threat-scan-title">Application scan</h2>
          <p>Deterministic review indicators from Android and APK evidence. Findings are not malware verdicts.</p>
        </div>
        <div className="inventory-actions">
          {busy ? <button className="button-secondary" onClick={() => void cancel()} type="button">Cancel scan</button> : null}
          <button className="button-primary" disabled={busy || loadingProfiles || userId === null} onClick={() => void run()} type="button">
            {busy ? "Scanning…" : report ? "Run scan again" : `Start ${strategy[0].toUpperCase()}${strategy.slice(1)} Scan`}
          </button>
        </div>
      </header>

      <div className="inventory-profile-row">
        <label htmlFor="scan-profile">Android profile</label>
        <SelectControl id="scan-profile" label="Android profile" disabled={busy || loadingProfiles || users.length === 0} value={userId === null ? "none" : String(userId)} onValueChange={(value) => {
          setUserId(value === "none" ? null : Number(value));
          setReport(null);
          setLiveFindings([]);
          setProgress(null);
          setError(null);
        }} options={[{ value: "none", label: "Choose a profile" }, ...users.map((user) => ({ value: String(user.id), label: profileLabel(user) }))]} />
        <label htmlFor="scan-strategy" className="scan-strategy-select">
          <span>Scan strategy</span>
          <SelectControl id="scan-strategy" label="Scan strategy" disabled={busy} value={strategy} onValueChange={(value) => setStrategy(value as ScanStrategy)} options={[
            { value: "quick", label: "Quick · inventory only" }, { value: "smart", label: "Smart · recommended" }, { value: "deep", label: "Deep · extended checks" },
          ]} />
        </label>
        {loadingProfiles ? <span role="status">Loading profiles…</span> : null}
      </div>

      <p className="inventory-coverage-note">Smart checks a bounded package sample. APK sets larger than a scan slot are deferred before transfer so one application cannot use the whole scan budget.</p>

      {error ? <OperationErrorPanel error={error} mode={mode} /> : null}

      {busy && progress ? (
        <div className="scan-progress" role="status" aria-live="polite">
          <div className="scan-progress-heading">
            <strong>{stageLabel(progress.stage)}</strong>
            <span>{progress.completed} of {progress.total || "…"}</span>
          </div>
          <progress max={Math.max(progress.total, 1)} value={Math.min(progress.completed, Math.max(progress.total, 1))} />
          <p className="scan-live-metrics">Elapsed {formatDuration(elapsedMs)} <span aria-hidden="true">·</span> APK transfer {formatBytes(progress.apkTransferBytes)}</p>
          <p>{progress.currentPackageId ? `Inspecting ${progress.currentPackageId}` : "Reading the selected profile inventory"}</p>
          {progress.newlyObservedFindings.length || live.length ? (
            <p>Progressive findings: {live.length}. Review them below while the scan continues.</p>
          ) : null}
        </div>
      ) : null}

      {report ? <ScanSummary report={report} counts={counts!} mode={mode} /> : null}

      {live.length ? (
        <section className="scan-findings" aria-labelledby="scan-findings-title">
          <div className="scan-section-heading">
            <div>
              <h3 id="scan-findings-title">{report ? "Findings" : "Findings observed so far"} ({live.length})</h3>
            </div>
          </div>
          {visibleFindings.map((item) => <FindingCard key={`${item.packageId}:${item.finding.ruleId}`} item={item} mode={mode} />)}
          {visibleCount < live.length ? <Button className="scan-more" onClick={() => setVisibleCount((count) => count + PAGE_SIZE)} size="small" type="button">Show 50 more findings</Button> : null}
        </section>
      ) : null}

      {report ? (
        <section className="scan-applications" aria-labelledby="scan-apps-title">
          <div className="scan-section-heading">
            <div>
              <p className="eyebrow">Applications by classification</p>
              <h3 id="scan-apps-title">Inspected and uninspected packages</h3>
            </div>
          </div>
          <div className="inventory-filters scan-filters">
            <label>
              <span>Search package or finding</span>
              <Input value={query} onChange={(event) => { setQuery(event.currentTarget.value); setVisibleCount(PAGE_SIZE); }} placeholder="Package ID or finding" type="search" />
            </label>
            <label>
              <span>Classification</span>
              <SelectControl label="Classification" value={filter} onValueChange={(value) => { setFilter(value as ClassificationFilter); setVisibleCount(PAGE_SIZE); }} options={[
                { value: "all", label: "All classifications" }, { value: "noConcerningFindings", label: "No concerning findings" }, { value: "reviewSuggested", label: "Review suggested" }, { value: "elevatedConcern", label: "Elevated concern" }, { value: "highConcern", label: "High concern" }, { value: "insufficientEvidence", label: "Insufficient evidence" }, { value: "notInspected", label: "Not inspected" },
              ]} />
            </label>
          </div>
          <p className="inventory-results-heading">Showing {Math.min(filtered.length, visibleCount)} of {filtered.length} matching packages · {report.coverage.uninspectedApplications} applications have no successful detail inspection.</p>
          <div className="scan-application-list">
            {filtered.slice(0, visibleCount).map((application) => <ApplicationResultCard key={application.packageId} application={application} mode={mode} onInspectPackage={onInspectPackage} />)}
          </div>
          {visibleCount < filtered.length ? <Button className="scan-more" onClick={() => setVisibleCount((count) => count + PAGE_SIZE)} size="small" type="button">Show 50 more</Button> : null}
          {filtered.length === 0 ? <p>No applications match this search and classification.</p> : null}
        </section>
      ) : null}

      {!report && !busy && !error && users.length === 0 ? (
        <StatePanel kind="empty" title="No selectable Android profiles" description="Refresh the device connection and confirm the selected device is authorized." />
      ) : null}
    </section>
  );

}

function ScanSummary({ report, counts, mode }: { report: ThreatScanReport; counts: Record<ApplicationClassification, number>; mode: ViewingMode }) {
  const { coverage } = report;
  const inspected = report.applications.filter((application) =>
    hasSuccessfulDetails(application.metadataState) || hasSuccessfulDetails(application.permissionState),
  ).length;
  const metadataCovered = report.applications.filter((application) => hasSuccessfulDetails(application.metadataState)).length;
  const permissionsCovered = report.applications.filter((application) => hasSuccessfulDetails(application.permissionState)).length;
  return (
    <section className="scan-summary" aria-label="Scan summary">
      <div className="scan-summary-heading">
        <div>
          <p className={`eyebrow scan-completion scan-completion--${report.completion}`}>{report.strategy} scan - {report.completion === "complete" ? "finished" : report.completion}</p>
          <h3>{coverage.totalApplications} applications in inventory</h3>
          <p>{coverage.inventoryComplete ? "Complete package snapshot." : "Partial package snapshot."} Results describe collected evidence only.</p>
        </div>
        <strong className="scan-duration">{formatDuration(coverage.elapsedMilliseconds)}</strong>
      </div>
      <div className="scan-coverage-grid" aria-label="Inspection coverage">
        <CoverageMeter label="Inventory" value={coverage.inventoryComplete ? 100 : null} summary={`${coverage.totalApplications} packages - ${coverage.inventoryComplete ? "complete snapshot" : "partial snapshot"}`} />
        <CoverageMeter label="Any detail evidence" value={percentage(inspected, coverage.totalApplications)} summary={`${inspected} of ${coverage.totalApplications} packages`} />
        <CoverageMeter label="Permissions" value={percentage(permissionsCovered, coverage.totalApplications)} summary={`${permissionsCovered} of ${coverage.totalApplications} packages`} />
        <CoverageMeter label="APK metadata" value={percentage(metadataCovered, coverage.totalApplications)} summary={`${metadataCovered} of ${coverage.totalApplications} packages`} />
      </div>
      <div className="scan-stat-grid">
        <ScanStat label="No concerning findings" value={counts.noConcerningFindings} />
        <ScanStat label="Review suggested" value={counts.reviewSuggested} />
        <ScanStat label="Elevated concern" value={counts.elevatedConcern} />
        <ScanStat label="High concern" value={counts.highConcern} />
        <ScanStat label="Insufficient evidence" value={counts.insufficientEvidence} />
        <ScanStat label="Not inspected" value={counts.notInspected} />
      </div>
      {mode === "advanced" ? (
        <details className="scan-technical-metrics">
          <summary>Advanced scan metrics and limits</summary>
          <dl>
            <div><dt>Permission inspections</dt><dd>{coverage.permissionInspected}</dd></div>
            <div><dt>APK size estimates</dt><dd>{coverage.metadataSizeEstimates}</dd></div>
            <div><dt>APK metadata reads</dt><dd>{coverage.metadataInspected} - {coverage.metadataTriageInspected} prioritized / {coverage.metadataCoverageSampled} sample</dd></div>
            <div><dt>Metadata candidates deferred by transfer budget</dt><dd>{coverage.metadataDeferredForTransferBudget}</dd></div>
            <div><dt>APK transfer</dt><dd>{formatBytes(coverage.apkTransferBytes)} of {formatBytes(coverage.budget.maxApkTransferBytes)}</dd></div>
            <div><dt>Peak temporary staging</dt><dd>{formatBytes(coverage.peakStagingBytes)} of {formatBytes(coverage.budget.maxStagingBytes)}</dd></div>
            <div><dt>Partial / failed / skipped sections</dt><dd>{coverage.partialApplications} / {coverage.failedSections} / {coverage.skippedSections}</dd></div>
            <div><dt>Not inspected</dt><dd>{coverage.uninspectedApplications} packages</dd></div>
            <div><dt>Concurrency / time cap</dt><dd>{coverage.maxConcurrentOperations} operation - {formatDuration(coverage.budget.maxDurationMilliseconds)}</dd></div>
          </dl>
        </details>
      ) : null}
      <p className="inventory-notice">No finding means the configured rules did not match the evidence collected. Uninspected applications remain unassessed.</p>
    </section>
  );
}

function CoverageMeter({ label, value, summary }: { label: string; value: number | null; summary: string }) {
  return (
    <div className="scan-coverage-meter">
      <div><strong>{label}</strong><span>{summary}</span></div>
      {value === null ? <progress aria-label={`${label}: partial, total unknown`} /> : <progress aria-label={`${label}: ${Math.round(value)} percent`} max={100} value={value} />}
    </div>
  );
}

function hasSuccessfulDetails(state: ApplicationScanResult["metadataState"]): boolean {
  return state === "available" || state === "partial";
}

function percentage(numerator: number, denominator: number): number | null {
  return denominator > 0 ? (numerator / denominator) * 100 : null;
}

function ScanStat({ label, value }: { label: string; value: number }) {
  return <div className="scan-stat"><span>{value}</span><small>{label}</small></div>;
}
function FindingCard({ item, mode }: { item: PackageFinding; mode: ViewingMode }) {
  return (
    <article className={`finding-card finding-card--${item.finding.concern}`}>
      <div className="finding-card-heading">
        <div><strong>{item.finding.title}</strong><code>{item.packageId}</code></div>
        <span>{concernLabel(item.finding.concern)}</span>
      </div>
      <p>{item.finding.explanation}</p>
      {mode === "advanced" ? (
        <details>
          <summary>Rule and evidence details</summary>
          <p><strong>{item.finding.ruleId}</strong> · Observation confidence: {item.finding.evidenceConfidence} · {item.finding.interpretation}</p>
          <h4>Supporting observations</h4>
          <EvidenceList evidence={item.finding.supportingEvidence} />
          <h4>Neutral context</h4>
          <EvidenceList evidence={item.finding.contextEvidence} />
          <Limitations items={item.finding.limitations} />
        </details>
      ) : <p className="finding-reassurance">This is a review indicator, not a malware verdict.</p>}
    </article>
  );
}

function ApplicationResultCard({ application, mode, onInspectPackage }: {
  application: ApplicationScanResult;
  mode: ViewingMode;
  onInspectPackage?: (packageId: string) => void;
}) {
  const findings = application.findings;
  const metadataDiagnostic = application.metadataDiagnostic && application.metadataError
    ? toDeviceApiError(
      { code: application.metadataError, diagnostic: application.metadataDiagnostic },
      { operation: "apkMetadataExtraction", stage: "scanMetadataInspection", partialResultsAvailable: true },
    )
    : null;
  const permissionDiagnostic = application.permissionDiagnostic && application.permissionError
    ? toDeviceApiError(
      { code: application.permissionError, diagnostic: application.permissionDiagnostic },
      { operation: "permissionInspection", stage: "scanPermissionInspection", partialResultsAvailable: true },
    )
    : null;
  return (
    <article className={`scan-application-row scan-application-row--${application.classification}`}>
      <details>
        <summary className="scan-application-summary">
          <code>{application.packageId}</code>
          <Badge className={`classification-badge classification-badge--${application.classification}`} tone={classificationTone(application.classification)}>{classificationLabel(application.classification)}</Badge>
          <span className="scan-section-states">Metadata: {sectionLabel(application.metadataState, application.metadataSkipReason, application.metadataError)} - permissions: {sectionLabel(application.permissionState, application.permissionSkipReason, application.permissionError)}</span>
        </summary>
        <div className="scan-application-detail">
          {onInspectPackage ? <button className="button-secondary" onClick={() => onInspectPackage(application.packageId)} type="button">Inspect this package in inventory</button> : null}
          {findings.map((finding) => <p className="scan-inline-finding" key={finding.ruleId}><strong>{finding.title}.</strong> {finding.explanation}</p>)}
          {findings.length === 0 && application.classification === "noConcerningFindings" ? <p>No concerning rule matched the evidence collected for this package.</p> : null}
          {findings.length === 0 && application.classification === "insufficientEvidence" ? <p>Available evidence was not enough to assess every configured area. Open the package in inventory for focused details.</p> : null}
          {application.classification === "notInspected" ? <p className="scan-limitation">No detail inspection was scheduled. This package remains unassessed.</p> : null}
          {application.limitations.map((limitation) => <p className="scan-limitation" key={limitation}>{limitation}</p>)}
          {(metadataDiagnostic || permissionDiagnostic) ? mode === "advanced" ? (
            <details className="scan-evidence-details">
              <summary>Inspection diagnostics</summary>
              {metadataDiagnostic ? <OperationErrorPanel error={metadataDiagnostic} mode="advanced" /> : null}
              {permissionDiagnostic ? <OperationErrorPanel error={permissionDiagnostic} mode="advanced" /> : null}
            </details>
          ) : (
            <p className="scan-limitation">Some details could not be read. Other available evidence is retained.</p>
          ) : null}
          {mode === "advanced" ? (
            <details className="scan-evidence-details">
              <summary>Advanced evidence ({application.evidence.length})</summary>
              <EvidenceList evidence={application.evidence} />
              {application.findings.map((finding) => <p key={finding.ruleId}><strong>{finding.ruleId}</strong> - Confidence: {finding.evidenceConfidence}</p>)}
            </details>
          ) : null}
        </div>
      </details>
    </article>
  );
}
function EvidenceList({ evidence }: { evidence: ThreatScanProgress["newlyObservedFindings"][number]["finding"]["supportingEvidence"] }) {
  if (!evidence.length) return <p>No supporting evidence details were retained.</p>;
  return (
    <ul className="scan-evidence-list">
      {evidence.map((fact, index) => (
        <li key={`${fact.code}:${fact.value}:${index}`}>
          <strong>{evidenceLabel(fact.code)}:</strong> <code>{fact.value}</code>
          <small>{fact.provenance.source} · {fact.provenance.reliability} · {fact.provenance.freshness} · {fact.provenance.collectionState}</small>
        </li>
      ))}
    </ul>
  );
}

function Limitations({ items }: { items: string[] }) {
  return <ul className="scan-limitations">{items.map((item) => <li key={item}>{item}</li>)}</ul>;
}

function mergeFindings(current: PackageFinding[], added: PackageFinding[]): PackageFinding[] {
  const values = new Map(current.map((item) => [`${item.packageId}:${item.finding.ruleId}`, item]));
  for (const item of added) values.set(`${item.packageId}:${item.finding.ruleId}`, item);
  return [...values.values()].sort((left, right) => {
    const concern = concernPriority(left.finding.concern) - concernPriority(right.finding.concern);
    return concern || left.packageId.localeCompare(right.packageId) || left.finding.ruleId.localeCompare(right.finding.ruleId);
  });
}

function concernPriority(value: DetectionFinding["concern"]): number {
  return value === "highConcern" ? 0 : value === "elevatedConcern" ? 1 : 2;
}

function classificationPriority(value: ApplicationClassification): number {
  switch (value) {
    case "highConcern": return 0;
    case "elevatedConcern": return 1;
    case "reviewSuggested": return 2;
    case "insufficientEvidence": return 3;
    case "noConcerningFindings": return 4;
    case "notInspected": return 5;
  }
}

function classificationCounts(applications: ApplicationScanResult[]): Record<ApplicationClassification, number> {
  return applications.reduce((counts, application) => {
    counts[application.classification] += 1;
    return counts;
  }, {
    noConcerningFindings: 0,
    reviewSuggested: 0,
    elevatedConcern: 0,
    highConcern: 0,
    insufficientEvidence: 0,
    notInspected: 0,
  });
}

function profileLabel(user: AndroidUser): string {
  const labels: Record<AndroidUser["kind"], string> = {
    primary: "Primary profile",
    managedProfile: "Managed profile",
    guest: "Guest profile",
    restricted: "Restricted profile",
    unknown: "Profile",
  };
  return `${labels[user.kind]} · user ${user.id}`;
}

function classificationLabel(value: ApplicationClassification): string {
  const labels: Record<ApplicationClassification, string> = {
    noConcerningFindings: "No concerning findings",
    reviewSuggested: "Review suggested",
    elevatedConcern: "Elevated concern",
    highConcern: "High concern",
    insufficientEvidence: "Insufficient evidence",
    notInspected: "Not inspected",
  };
  return labels[value];
}

function classificationTone(value: ApplicationClassification): "neutral" | "accent" | "positive" | "warning" | "danger" {
  if (value === "highConcern") return "danger";
  if (value === "elevatedConcern" || value === "reviewSuggested") return "warning";
  if (value === "noConcerningFindings") return "positive";
  if (value === "insufficientEvidence") return "warning";
  return "neutral";
}

function concernLabel(value: DetectionFinding["concern"]): string {
  return value === "reviewSuggested" ? "Review suggested" : value === "elevatedConcern" ? "Elevated concern" : "High concern";
}

function sectionLabel(state: string, reason: string | null, error: string | null): string {
  if (state === "skipped" && reason === "strategyBudget") return "skipped by scan budget";
  if (state === "skipped" && reason === "aggregateTransferBudget") return "deferred: remaining transfer allowance is too small";
  if (state === "skipped" && reason === "perApplicationTransferBudget") return "deferred before transfer: exceeds this scan slot";
  if (state === "skipped" && reason === "timeBudget") return "time budget reached";
  if (state === "skipped" && reason === "cancelled") return "not started because the scan was cancelled";
  if (state === "failed" && error) return `failed (${error})`;
  return state;
}

function stageLabel(stage: ThreatScanProgress["stage"]): string {
  return stage === "inventory" ? "Reading package inventory" : stage === "permissionInspection" ? "Inspecting permissions" : stage === "metadataInspection" ? "Inspecting selected APK metadata" : "Finalizing results";
}

function evidenceLabel(code: string): string {
  return code.replace(/([A-Z])/g, " $1").replace(/^./, (value) => value.toUpperCase());
}

function formatBytes(value: number): string {
  if (value < 1024) return `${value} B`;
  const units = ["KiB", "MiB", "GiB"];
  let size = value;
  let unit = "B";
  for (const nextUnit of units) {
    size /= 1024;
    unit = nextUnit;
    if (size < 1024) break;
  }
  return `${size.toFixed(1)} ${unit}`;
}

function formatDuration(milliseconds: number): string {
  if (milliseconds < 1000) return `${milliseconds} ms`;
  const seconds = milliseconds / 1000;
  return seconds < 60 ? `${seconds.toFixed(1)} s` : `${Math.floor(seconds / 60)} min ${Math.round(seconds % 60)} s`;
}
