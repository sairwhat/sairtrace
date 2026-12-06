import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  listApplicationUsers,
  readApplicationInventory,
  readApplicationMetadata,
  readApplicationPermissions,
  type AndroidUser,
  type ApplicationPermission,
  type ApplicationApkMetadata,
  type ApplicationPermissionReport,
  type PermissionGrantState,
  type SpecialAccessObservation,
  type ApplicationInventory,
  type ApplicationKind,
  type InstalledApplication,
  type LauncherVisibility,
} from "../applicationApi";
import { cancelDeviceOperation, DeviceApiError, toDeviceApiError, type DeviceDiagnostic } from "../deviceApi";
import { OperationErrorPanel } from "./OperationErrorPanel";
import { StatePanel } from "./StatePanel";
import { Badge } from "./ui/badge";
import { Button } from "./ui/button";
import { Input } from "./ui/input";
import { SelectControl } from "./ui/select";

const PAGE_SIZE = 100;

type ViewingMode = "simple" | "advanced";
type BusyState = "profiles" | "inventory" | "metadata" | "permissions" | null;
type KindFilter = "all" | ApplicationKind;
type LauncherFilter = "all" | LauncherVisibility;

export function ApplicationInventoryPanel({
  deviceId,
  sessionRevision,
  mode = "simple",
  onInventorySummary,
  targetPackageId = null,
}: {
  deviceId: number | null;
  sessionRevision: number | null;
  mode?: ViewingMode;
  onInventorySummary?: (summary: { count: number; deviceId: number; sessionRevision: number; userId: number } | null) => void;
  targetPackageId?: string | null;
}) {
  const hasSelectedSession = deviceId !== null && sessionRevision !== null;
  const sessionKey = hasSelectedSession ? `${deviceId}:${sessionRevision}` : "none";
  const sessionKeyRef = useRef(sessionKey);
  sessionKeyRef.current = sessionKey;
  const [users, setUsers] = useState<AndroidUser[]>([]);
  const [userId, setUserId] = useState<number | null>(null);
  const [inventory, setInventory] = useState<ApplicationInventory | null>(null);
  const [apkMetadata, setApkMetadata] = useState<ApplicationApkMetadata | null>(null);
  const [permissionReport, setPermissionReport] = useState<ApplicationPermissionReport | null>(null);
  const [selectedPackageId, setSelectedPackageId] = useState<string | null>(null);
  const metadataTarget = `${sessionKey}:${userId ?? "none"}:${selectedPackageId ?? "none"}`;
  const metadataTargetRef = useRef(metadataTarget);
  metadataTargetRef.current = metadataTarget;
  const [busy, setBusy] = useState<BusyState>(null);
  const [error, setError] = useState<DeviceApiError | null>(null);
  const [search, setSearch] = useState("");
  const [kindFilter, setKindFilter] = useState<KindFilter>("all");
  const [launcherFilter, setLauncherFilter] = useState<LauncherFilter>("all");
  const [sortOrder, setSortOrder] = useState<"packageIdAsc" | "packageIdDesc">("packageIdAsc");
  const [page, setPage] = useState(0);
  const busyStateRef = useRef<BusyState>(busy);
  busyStateRef.current = busy;
  const activeOperation = useRef<string | null>(null);
  const busyRef = useRef(false);
  const sequence = useRef(0);

  const makeOperationId = useCallback(() => {
    sequence.current += 1;
    return `inventory-${Date.now()}-${sequence.current}`;
  }, []);

  const loadProfiles = useCallback(async () => {
    if (!hasSelectedSession || busyRef.current) return;
    busyRef.current = true;
    setBusy("profiles");
    setError(null);
    onInventorySummary?.(null);
    const requestSession = sessionKey;
    const operationId = makeOperationId();
    activeOperation.current = operationId;
    try {
      const snapshot = await listApplicationUsers(operationId);
      if (sessionKeyRef.current !== requestSession) return;
      if (snapshot.deviceId !== deviceId || snapshot.sessionRevision !== sessionRevision) {
        setError(toDeviceApiError({ code: "selectionExpired" }, { operation: "profileListing", stage: "profileListing" }));
        setUsers([]);
        setInventory(null);
        setApkMetadata(null);
        setPermissionReport(null);
        return;
      }
      setUsers(snapshot.users);
      setUserId((current) =>
        current !== null && snapshot.users.some((user) => user.id === current) ? current : null,
      );
      setInventory(null);
      setApkMetadata(null);
      setPermissionReport(null);
      setSelectedPackageId(null);
    } catch (cause) {
      if (sessionKeyRef.current === requestSession) {
        setUsers([]);
        setInventory(null);
        setApkMetadata(null);
        setPermissionReport(null);
        setError(toDeviceApiError(cause, { operation: "profileListing", stage: "profileListing" }));
      }
    } finally {
      if (activeOperation.current === operationId) {
        activeOperation.current = null;
        busyRef.current = false;
        setBusy(null);
      }
    }
  }, [deviceId, hasSelectedSession, makeOperationId, onInventorySummary, sessionKey, sessionRevision]);

  useEffect(() => {
    busyRef.current = false;
    activeOperation.current = null;
    setBusy(null);
    setUsers([]);
    setUserId(null);
    setInventory(null);
    setApkMetadata(null);
    setPermissionReport(null);
    setSelectedPackageId(null);
    setError(null);
    setPage(0);
    onInventorySummary?.(null);
    if (hasSelectedSession) void loadProfiles();
    return () => {
      const operationId = activeOperation.current;
      if (operationId) {
        activeOperation.current = null;
        busyRef.current = false;
        void cancelDeviceOperation(operationId).catch(() => undefined);
      }
    };
  }, [hasSelectedSession, loadProfiles, onInventorySummary, sessionKey]);

  useEffect(() => {
    if (!targetPackageId) return;
    setSearch(targetPackageId);
    setPage(0);
  }, [targetPackageId]);

  useEffect(() => {
    if (!targetPackageId || !inventory?.applications.some((application) => application.packageId === targetPackageId)) return;
    setSelectedPackageId(targetPackageId);
  }, [inventory, targetPackageId]);

  const refreshInventory = async () => {
    if (!hasSelectedSession || userId === null || busyRef.current) return;
    busyRef.current = true;
    setBusy("inventory");
    setError(null);
    setInventory(null);
    setApkMetadata(null);
    setPermissionReport(null);
    setSelectedPackageId(null);
    setPage(0);
    onInventorySummary?.(null);
    const requestSession = sessionKey;
    const requestUserId = userId;
    const operationId = makeOperationId();
    activeOperation.current = operationId;
    try {
      const nextInventory = await readApplicationInventory(operationId, requestUserId);
      if (sessionKeyRef.current !== requestSession) return;
      if (
        nextInventory.deviceId !== deviceId ||
        nextInventory.sessionRevision !== sessionRevision ||
        nextInventory.user.id !== requestUserId
      ) {
        setError(toDeviceApiError({ code: "selectionExpired" }, { operation: "inventoryRead", stage: "inventoryRead" }));
        return;
      }
      setInventory(nextInventory);
      onInventorySummary?.({
        count: nextInventory.applications.length,
        deviceId: nextInventory.deviceId,
        sessionRevision: nextInventory.sessionRevision,
        userId: nextInventory.user.id,
      });
    } catch (cause) {
      if (sessionKeyRef.current === requestSession) {
        setError(toDeviceApiError(cause, { operation: "inventoryRead", stage: "inventoryRead" }));
      }
    } finally {
      if (activeOperation.current === operationId) {
        activeOperation.current = null;
        busyRef.current = false;
        setBusy(null);
      }
    }
  };

  const cancel = async () => {
    const operationId = activeOperation.current;
    if (!operationId) return;
    try {
      await cancelDeviceOperation(operationId);
    } catch {
      setError(toDeviceApiError({ code: "internal" }, { operation: "inventoryRead", stage: "inventoryRead" }));
    }
  };

  const loadApkMetadata = async () => {
    if (!hasSelectedSession || userId === null || !selectedApplication || busyRef.current) return;
    busyRef.current = true;
    setBusy("metadata");
    setError(null);
    setApkMetadata(null);
    const requestSession = sessionKey;
    const requestUserId = userId;
    const requestPackageId = selectedApplication.packageId;
    const requestTarget = `${requestSession}:${requestUserId}:${requestPackageId}`;
    const operationId = makeOperationId();
    activeOperation.current = operationId;
    try {
      const metadata = await readApplicationMetadata(
        operationId,
        requestUserId,
        requestPackageId,
        navigator.language || "en",
      );
      if (sessionKeyRef.current !== requestSession || metadataTargetRef.current !== requestTarget) return;
      if (
        metadata.deviceId !== deviceId ||
        metadata.sessionRevision !== sessionRevision ||
        metadata.userId !== requestUserId ||
        metadata.packageId !== requestPackageId
      ) {
        setError(toDeviceApiError({ code: "selectionExpired" }, { operation: "apkMetadataExtraction", stage: "apkMetadataExtraction" }));
        return;
      }
      setApkMetadata(metadata);
    } catch (cause) {
      if (sessionKeyRef.current === requestSession && metadataTargetRef.current === requestTarget) {
        setError(toDeviceApiError(cause, { operation: "apkMetadataExtraction", stage: "apkMetadataExtraction" }));
      }
    } finally {
      if (activeOperation.current === operationId) {
        activeOperation.current = null;
        busyRef.current = false;
        setBusy(null);
      }
    }
  };

  const loadApplicationPermissions = async () => {
    if (!hasSelectedSession || userId === null || !selectedApplication || busyRef.current) return;
    busyRef.current = true;
    setBusy("permissions");
    setError(null);
    setPermissionReport(null);
    const requestSession = sessionKey;
    const requestUserId = userId;
    const requestPackageId = selectedApplication.packageId;
    const requestTarget = `${requestSession}:${requestUserId}:${requestPackageId}`;
    const operationId = makeOperationId();
    activeOperation.current = operationId;
    try {
      const report = await readApplicationPermissions(
        operationId,
        requestUserId,
        requestPackageId,
      );
      if (sessionKeyRef.current !== requestSession || metadataTargetRef.current !== requestTarget) return;
      if (
        report.deviceId !== deviceId ||
        report.sessionRevision !== sessionRevision ||
        report.userId !== requestUserId ||
        report.packageId !== requestPackageId
      ) {
        setError(toDeviceApiError({ code: "selectionExpired" }, { operation: "permissionInspection", stage: "permissionInspection" }));
        return;
      }
      setPermissionReport(report);
    } catch (cause) {
      if (sessionKeyRef.current === requestSession && metadataTargetRef.current === requestTarget) {
        setError(toDeviceApiError(cause, { operation: "permissionInspection", stage: "permissionInspection" }));
      }
    } finally {
      if (activeOperation.current === operationId) {
        activeOperation.current = null;
        busyRef.current = false;
        setBusy(null);
      }
    }
  };

  useEffect(() => {
    if (
      busyRef.current &&
      (busyStateRef.current === "metadata" || busyStateRef.current === "permissions") &&
      activeOperation.current
    ) {
      void cancelDeviceOperation(activeOperation.current).catch(() => undefined);
    }
    setApkMetadata(null);
    setPermissionReport(null);
  }, [metadataTarget]);

  const visibleApplications = useMemo(() => {
    if (!inventory) return [];
    const normalizedQuery = search.trim().toLocaleLowerCase();
    const filtered = inventory.applications.filter((application) => {
      const hasMatchingLabel =
        application.packageId === apkMetadata?.packageId &&
        apkMetadata.labels.some((label) => label.value?.toLocaleLowerCase().includes(normalizedQuery));
      if (
        normalizedQuery &&
        !application.packageId.toLocaleLowerCase().includes(normalizedQuery) &&
        !hasMatchingLabel
      ) return false;
      if (kindFilter !== "all" && application.kind !== kindFilter) return false;
      if (launcherFilter !== "all" && application.launcherVisibility !== launcherFilter) return false;
      return true;
    });
    filtered.sort((left, right) => {
      const order = left.packageId.localeCompare(right.packageId);
      return sortOrder === "packageIdAsc" ? order : -order;
    });
    return filtered;
  }, [apkMetadata, inventory, kindFilter, launcherFilter, search, sortOrder]);

  const pageCount = Math.max(1, Math.ceil(visibleApplications.length / PAGE_SIZE));
  const pageStart = page * PAGE_SIZE;
  const pageApplications = visibleApplications.slice(pageStart, pageStart + PAGE_SIZE);
  const selectedApplication = inventory?.applications.find(
    (application) => application.packageId === selectedPackageId,
  ) ?? null;
  const currentPermissionReport = permissionReport &&
    permissionReport.deviceId === deviceId &&
    permissionReport.sessionRevision === sessionRevision &&
    permissionReport.userId === userId &&
    permissionReport.packageId === selectedPackageId
    ? permissionReport
    : null;
  if (!hasSelectedSession) {
    return (
      <section className="inventory-card" aria-labelledby="inventory-title">
        <StatePanel
          description="Go to Overview, confirm your authorization, and select one ready USB device or local emulator. Inventory is always tied to that current connection."
          kind="unavailable"
          title="Select an authorized device to inspect its applications"
        />
      </section>
    );
  }

  return (
    <section className="inventory-card" aria-labelledby="inventory-title" aria-busy={busy !== null}>
      <header className="inventory-header">
        <div>
          <h2 id="inventory-title">Installed applications</h2>
          <p>Package identifiers and Android package-manager data for the selected profile.</p>
        </div>
        <div className="inventory-actions">
          {busy ? <Button onClick={() => void cancel()} size="small" variant="ghost" type="button">Cancel request</Button> : null}
          <Button disabled={busy !== null} onClick={() => void loadProfiles()} size="small" type="button">
            Refresh profiles
          </Button>
        </div>
      </header>

      {targetPackageId ? <p className="targeted-inspection-note" role="status">Selected from scan: <code>{targetPackageId}</code>. Choose Load inventory to read its current profile details, then select it to inspect metadata or permissions.</p> : null}

      {error ? <OperationErrorPanel error={error} mode={mode} /> : null}

      <div className="inventory-profile-row">
        <label htmlFor="inventory-user">Android profile</label>
        <SelectControl
          id="inventory-user"
          label="Android profile"
          disabled={busy !== null || users.length === 0}
          onValueChange={(value) => {
            const nextUserId = value === "none" ? null : Number(value);
            setUserId(Number.isInteger(nextUserId) && nextUserId !== null ? nextUserId : null);
            onInventorySummary?.(null);
            setInventory(null);
            setSelectedPackageId(null);
            setApkMetadata(null);
            setPermissionReport(null);
          }}
          value={userId === null ? "none" : String(userId)}
          options={[{ value: "none", label: "Choose a profile" }, ...users.map((user) => ({ value: String(user.id), label: profileLabel(user) }))]}
        />
        {users.length === 0 && busy === "profiles" ? <span role="status">Loading device profiles…</span> : null}
      </div>

      {userId !== null ? (
        <div className="inventory-refresh-row">
          <p>Refresh retrieves a new snapshot from the selected device and profile.</p>
          <button className="button-primary" disabled={busy !== null} onClick={() => void refreshInventory()} type="button">
            {busy === "inventory" ? "Loading inventory…" : inventory ? "Refresh inventory" : "Load inventory"}
          </button>
        </div>
      ) : null}

      {busy === "inventory" ? (
        <StatePanel kind="loading" title="Reading installed applications" description="The UI remains available while bounded package-manager requests run. You can cancel this request." />
      ) : null}
      {busy === "metadata" ? (
        <StatePanel kind="loading" title="Reading local APK resources" description="SairTrace transfers bounded APK data from the selected profile, inspects it locally, and removes each temporary copy when finished. You can cancel this request." />
      ) : null}
      {busy === "permissions" ? (
        <StatePanel kind="loading" title="Reading permission and special access state" description="SairTrace reads package-manager, AppOps, profile settings, and supported device policy data. This inspection does not change permissions or device settings. You can cancel it." />
      ) : null}

      {inventory ? (
        <>
          {inventory.completeness === "partial" ? (
            <div className="inventory-notice" role="status">
              Some package details or launcher data could not be read. Fields marked Unknown remain unknown.
              {inventory.issues.includes("packageDetailsUnavailable") ? <span> Package details are unavailable from this Android response.</span> : null}
              {inventory.issues.includes("launcherQueryUnavailable") ? <span> Launcher visibility is unknown because the package-manager query was unavailable.</span> : null}
              {inventory.issues.includes("installerMetadataUnavailable") ? <span> Installer information is unavailable because this device’s package manager rejected its optional installer query; the package list was retrieved without it.</span> : null}
            </div>
          ) : null}
          {mode === "advanced" && (inventory.diagnostics?.length ?? 0) > 0 ? (
            <InventoryDiagnostics diagnostics={inventory.diagnostics ?? []} />
          ) : null}
          {inventory.issues.includes("packageManagerVisibilityMayBeLimited") ? (
            <p className="inventory-coverage-note" role="note">
              This list reflects packages visible to Android’s package manager for this profile and the ADB shell. Android version and profile visibility rules can limit results.
            </p>
          ) : null}

          <div className="inventory-filters" aria-label="Application inventory filters">
            <label>
              <span>Search package ID or loaded app name</span>
              <Input onChange={(event) => { setSearch(event.currentTarget.value); setPage(0); }} placeholder="Package ID or loaded name" type="search" value={search} />
            </label>
            <label>
              <span>Application type</span>
              <SelectControl label="Application type" value={kindFilter} onValueChange={(value) => { setKindFilter(value as KindFilter); setPage(0); }} options={[
                { value: "all", label: "All types" }, { value: "system", label: "System" }, { value: "updatedSystem", label: "Updated system" }, { value: "thirdParty", label: "Third-party" }, { value: "unknown", label: "Unknown" },
              ]} />
            </label>
            <label>
              <span>Launcher activity</span>
              <SelectControl label="Launcher activity" value={launcherFilter} onValueChange={(value) => { setLauncherFilter(value as LauncherFilter); setPage(0); }} options={[
                { value: "all", label: "All states" }, { value: "visible", label: "Found" }, { value: "notVisible", label: "Not found" }, { value: "unknown", label: "Unknown" }, { value: "unsupported", label: "Unsupported" },
              ]} />
            </label>
            <label>
              <span>Sort</span>
              <SelectControl label="Sort applications" value={sortOrder} onValueChange={(value) => setSortOrder(value as typeof sortOrder)} options={[
                { value: "packageIdAsc", label: "Package ID A to Z" }, { value: "packageIdDesc", label: "Package ID Z to A" },
              ]} />
            </label>
          </div>

          <div className="inventory-results-heading" role="status">
            {visibleApplications.length} applications shown from {inventory.applications.length} packages in profile {inventory.user.id}.
          </div>
          {visibleApplications.length === 0 ? (
            <StatePanel kind="empty" title="No applications match these filters" description="Clear the search or change a filter to see the loaded package list." />
          ) : (
            <div className="inventory-layout">
              <div>
                <div className="inventory-table-wrap">
                  <table className="inventory-table">
                    <caption className="sr-only">Installed applications for the selected Android profile</caption>
                    <thead><tr><th scope="col">Application</th><th scope="col">Type</th><th scope="col">Launcher</th></tr></thead>
                    <tbody>
                      {pageApplications.map((application) => (
                        <tr key={application.packageId} className={selectedPackageId === application.packageId ? "is-selected" : undefined}>
                          <th scope="row">
                            <button
                              aria-pressed={selectedPackageId === application.packageId}
                              className="application-row-select"
                              onClick={() => setSelectedPackageId(application.packageId)}
                              type="button"
                            >
                              {application.packageId === selectedPackageId && apkMetadata
                                ? preferredLabel(apkMetadata) || application.packageId
                                : application.packageId}
                            </button>
                          </th>
                          <td><Badge tone={application.kind === "thirdParty" ? "accent" : "neutral"}>{kindLabel(application.kind)}</Badge></td>
                          <td><Badge tone={application.launcherVisibility === "visible" ? "positive" : "neutral"}>{launcherLabel(application.launcherVisibility)}</Badge></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <div className="inventory-pagination">
                  <button className="button-secondary" disabled={page === 0} onClick={() => setPage((value) => Math.max(0, value - 1))} type="button">Previous</button>
                  <span>Page {page + 1} of {pageCount}</span>
                  <button className="button-secondary" disabled={page + 1 >= pageCount} onClick={() => setPage((value) => Math.min(pageCount - 1, value + 1))} type="button">Next</button>
                </div>
              </div>
              {selectedApplication ? (
                <ApplicationDetails
                  application={selectedApplication}
                  mode={mode}
                  profile={inventory.user}
                  metadata={apkMetadata?.packageId === selectedApplication.packageId ? apkMetadata : null}
                  permissionReport={currentPermissionReport}
                  permissionBusy={busy === "permissions"}
                  metadataBusy={busy === "metadata"}
                  disabled={busy !== null}
                  onReadMetadata={() => void loadApkMetadata()}
                  onReadPermissions={() => void loadApplicationPermissions()}
                />
              ) : (
                <StatePanel kind="empty" title="Choose an application" description="Select a package row to review its available details." />
              )}
            </div>
          )}
        </>
      ) : busy === null && userId !== null && !error ? (
        <StatePanel kind="empty" title="Inventory has not been loaded" description="Choose Load inventory to read packages for this profile." />
      ) : null}
    </section>
  );
}

function InventoryDiagnostics({ diagnostics }: { diagnostics: DeviceDiagnostic[] }) {
  return (
    <details className="operation-error-details inventory-notice">
      <summary>Inventory technical diagnostics ({diagnostics.length})</summary>
      {diagnostics.map((diagnostic, index) => (
        <dl key={`${diagnostic.operation}:${diagnostic.code}:${index}`}>
          <div><dt>Error category</dt><dd><code>{diagnostic.code}</code></dd></div>
          <div><dt>Operation</dt><dd><code>{diagnostic.operation}</code></dd></div>
          <div><dt>Stage</dt><dd><code>{diagnostic.stage}</code></dd></div>
          {diagnostic.technicalDetail ? <div><dt>Technical detail</dt><dd><code>{diagnostic.technicalDetail}</code></dd></div> : null}
          {diagnostic.exitCode !== undefined ? <div><dt>Process exit status</dt><dd><code>{diagnostic.exitCode}</code></dd></div> : null}
          {diagnostic.outputStream && diagnostic.observedBytes !== undefined && diagnostic.limitBytes !== undefined ? (
            <div><dt>Observed / limit</dt><dd><code>{diagnostic.outputStream}: {diagnostic.observedBytes.toLocaleString()} / {diagnostic.limitBytes.toLocaleString()} bytes</code></dd></div>
          ) : null}
        </dl>
      ))}
    </details>
  );
}

function ApplicationDetails({
  application,
  mode,
  profile,
  metadata,
  permissionReport,
  permissionBusy,
  metadataBusy,
  disabled,
  onReadMetadata,
  onReadPermissions,
}: {
  application: InstalledApplication;
  mode: ViewingMode;
  profile: AndroidUser;
  metadata: ApplicationApkMetadata | null;
  permissionReport: ApplicationPermissionReport | null;
  permissionBusy: boolean;
  metadataBusy: boolean;
  disabled: boolean;
  onReadMetadata: () => void;
  onReadPermissions: () => void;
}) {
  const label = metadata ? preferredLabel(metadata) : null;
  const rows: Array<[string, ReactNode]> = [
    ["Package ID", application.packageId],
    ["Profile", profileLabel(profile)],
    ["Application type", kindLabel(application.kind)],
    ["Version name", observationLabel(application.versionName)],
    ["Version code", observationLabel(application.versionCode)],
    ["UID", observationLabel(application.uid)],
    ["Enabled state", enabledLabel(application.enabledState)],
    ["Installer package", observationLabel(application.installerPackage)],
    ["First installed", observationLabel(application.firstInstallTime)],
    ["Last updated", observationLabel(application.lastUpdateTime)],
    ["Launcher activity", launcherLabel(application.launcherVisibility)],
  ];
  const visibleRows = mode === "advanced"
    ? rows
    : rows.filter(([rowLabel]) => !["Version code", "UID", "Installer package", "First installed", "Last updated"].includes(rowLabel));
  if (metadata) {
    rows.push(
      ["APK version name", observationLabel(metadata.manifest.versionName)],
      ["APK version code", observationLabel(metadata.manifest.versionCode)],
      ["Minimum SDK", observationLabel(metadata.manifest.minimumSdk)],
      ["Target SDK", observationLabel(metadata.manifest.targetSdk)],
      ["Split APKs", metadata.manifest.splitNames.length ? metadata.manifest.splitNames.join(", ") : "Base APK only or split names unavailable"],
    );
  }
  return (
    <aside className="application-details" aria-labelledby="application-details-title">
      <p className="eyebrow">App details</p>
      <h3 id="application-details-title">{label || application.packageId}</h3>
      <p className="application-detail-package">{application.packageId}</p>
      {metadata?.icon.state === "available" && metadata.icon.dataUrl ? (
        <img className="application-icon-preview" src={metadata.icon.dataUrl} alt={`Icon for ${label || application.packageId}`} />
      ) : null}
      <button className="button-secondary" disabled={disabled} onClick={onReadMetadata} type="button">
        {metadataBusy ? "Reading APK metadata…" : metadata ? "Refresh APK metadata" : "Read APK metadata"}
      </button>
      {!metadata ? (
        <p className="application-detail-note">APK metadata uses Android SDK Build-Tools with AAPT2. Install Build-Tools through Android Studio SDK Manager if unavailable. SairTrace does not install tools or accept SDK terms.</p>
      ) : null}
      {metadata?.icon.adaptive ? (
        <p className="application-detail-note">Adaptive icon preview combines the APK layers. Android launchers may apply an OEM-specific shape mask, so the displayed shape can differ.</p>
      ) : null}
      {metadata ? <ApkResourceDetails metadata={metadata} label={label} mode={mode} /> : null}
      <PermissionAnalysis
        mode={mode}
        report={permissionReport}
        busy={permissionBusy}
        disabled={disabled}
        onRead={onReadPermissions}
      />
      <dl className="detail-list">
        {visibleRows.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}
      </dl>
      {application.launcherVisibility === "notVisible" ? (
        <p className="application-detail-note">No launcher activity was returned for this profile. This alone is not a risk finding.</p>
      ) : null}
    </aside>
  );
}

function ApkResourceDetails({ metadata, label, mode }: { metadata: ApplicationApkMetadata; label: string | null; mode: ViewingMode }) {
  const labelState = metadata.labels.find((entry) => entry.locale === metadata.selectedLocale)?.state ?? "missing";
  return (
    <div className="apk-resource-details">
      <p><strong>Application label:</strong> {label || labelStateLabel(labelState)} <span>({metadata.selectedLocale || "default locale"})</span></p>
      {metadata.labels.some((entry) => entry.state === "blank" || entry.state === "whitespaceOnly") ? (
        <p className="application-detail-note">At least one locale has an explicitly blank or whitespace-only label. This is a metadata observation, not a risk finding.</p>
      ) : null}
      <p><strong>Icon:</strong> {iconStateLabel(metadata.icon.state)}{metadata.icon.adaptive ? " · adaptive" : ""}</p>
      {metadata.warnings.map((warning, index) => (
        <p className="inventory-notice" key={`${warning.code}:${index}`} role="status">
          {warning.code === "iconFrameworkResourceUnavailable"
            ? "The icon references an Android framework resource that is not contained in this app's APK, so SairTrace leaves the preview unavailable. Other available APK details remain usable."
            : warning.code === "iconResourceFormatUnsupported"
              ? "SairTrace could not interpret the icon resource response with its supported formats. Other available APK details remain usable; the icon is not classified as missing."
              : warning.code === "iconAssetUnavailable"
                ? "The referenced icon asset could not be read from this APK. Other available details remain usable; this does not establish that the application has no icon."
                : "Icon extraction stopped at a safety bound. Other available APK details remain usable; this does not establish that the icon is absent."}
          {mode === "advanced" ? (
            <span> Technical: {warning.code}{warning.observed !== null ? ` · observed ${warning.observed}` : ""}{warning.limit !== null ? ` · limit ${warning.limit}${warning.code === "iconResourceScanLimit" ? " resource entries" : " bytes"}` : ""}.</span>
          ) : null}
        </p>
      ))}
      {mode === "advanced" ? (
        <>
          {metadata.labels.length > 0 ? (
            <details>
              <summary>Localized labels ({metadata.labels.length})</summary>
              <ul>
                {metadata.labels.map((entry) => (
                  <li key={entry.locale || "default"}>
                    <span>{entry.locale || "Default"}: </span>
                    {entry.state === "available" && entry.value ? entry.value : labelStateLabel(entry.state)}
                  </li>
                ))}
              </ul>
            </details>
          ) : <p>No application label was found. The package identifier remains the display fallback.</p>}
          <div>
            <strong>Signing certificates:</strong>
            {metadata.signingCertificates.state === "available" ? (
              <ul>
                {metadata.signingCertificates.value.map((certificate) => (
                  <li key={`${certificate.scheme}:${certificate.sha256Fingerprint}`}>
                    {certificate.scheme} · SHA-256 {certificate.sha256Fingerprint} · {certificate.subject || "Subject unavailable"}
                  </li>
                ))}
              </ul>
            ) : <span> {observationLabel(metadata.signingCertificates)}</span>}
            <p className="application-detail-note">Certificate fields are descriptive and do not establish signature validity or trust.</p>
          </div>
        </>
      ) : null}
    </div>
  );
}

function PermissionAnalysis({
  mode,
  report,
  busy,
  disabled,
  onRead,
}: {
  mode: ViewingMode;
  report: ApplicationPermissionReport | null;
  busy: boolean;
  disabled: boolean;
  onRead: () => void;
}) {
  const [query, setQuery] = useState("");
  const [stateFilter, setStateFilter] = useState<"all" | "granted" | "denied" | "unknown">("all");
  const normalizedQuery = query.trim().toLocaleLowerCase();
  const permissions = report?.permissions.state === "available"
    ? report.permissions.value.filter((permission) => {
      if (mode === "simple" && permission.requestState !== "requested") return false;
      if (
        normalizedQuery &&
        !permission.identifier.toLocaleLowerCase().includes(normalizedQuery) &&
        !permissionLabel(permission.identifier).toLocaleLowerCase().includes(normalizedQuery) &&
        !permissionExplanation(permission.identifier).toLocaleLowerCase().includes(normalizedQuery)
      ) return false;
      return stateFilter === "all" || permissionMatchesFilter(permission, stateFilter);
    })
    : [];
  const specialAccess = report?.specialAccess.filter((entry) => {
    if (
      normalizedQuery &&
      !specialAccessTitle(entry.kind).toLocaleLowerCase().includes(normalizedQuery) &&
      !entry.kind.toLocaleLowerCase().includes(normalizedQuery)
    ) return false;
    return stateFilter === "all" || specialAccessMatchesFilter(entry, stateFilter);
  }) ?? [];

  return (
    <details className="permission-analysis">
      <summary>Permissions and special access</summary>
      <p className="application-detail-note">
        This is a read-only view of what Android reports for this profile. An unknown or unavailable state does not mean access was denied.
      </p>
      <button className="button-secondary" disabled={disabled} onClick={onRead} type="button">
        {busy ? "Inspecting permissions…" : report ? "Refresh permission details" : "Inspect permissions"}
      </button>
      {busy ? <p role="status">Reading package and access settings. This request can be cancelled.</p> : null}
      {report ? (
        <div className="permission-report" aria-live="polite">
          {report.completeness === "partial" ? (
            <p className="inventory-notice" role="status">
              Android did not provide every permission or access detail. Unavailable, unsupported, and unknown results remain distinct from denied.
            </p>
          ) : null}
          <p className="permission-explanation">
            {mode === "simple"
              ? "Requested means the app declared a permission. Granted and denied are explicit Android results for this profile. Special access is shown separately. None of these states is a threat judgment."
              : "Package declarations, profile-scoped grants, AppOps modes, and special-access settings come from separate Android sources. AppOps Default is not proof of allow or deny."}
          </p>
          <div className="permission-filters">
            <label>
              <span>Search permissions and access</span>
              <Input type="search" value={query} onChange={(event) => setQuery(event.currentTarget.value)} placeholder={mode === "advanced" ? "Permission ID or access type" : "Permission or access"} />
            </label>
            <label>
              <span>State</span>
              <SelectControl label="State" value={stateFilter} onValueChange={(value) => setStateFilter(value as typeof stateFilter)} options={[
                { value: "all", label: "All states" },
                { value: "granted", label: "Granted or enabled" },
                { value: "denied", label: "Denied or not enabled" },
                { value: "unknown", label: "Unknown or unavailable" },
              ]} />
            </label>
          </div>

          <h4>Special access</h4>
          {specialAccess.length ? (
            <ul className="special-access-list">
              {specialAccess.map((entry) => (
                <li key={entry.kind}>
                  <strong>{specialAccessTitle(entry.kind)}</strong>
                  <span>{specialAccessStateLabel(entry.state)}</span>
                  <small>{specialAccessExplanation(entry)}</small>
                  {mode === "advanced" ? (
                    <div className="permission-advanced-detail">
                      <span>Capability declared: {specialAccessEvidenceLabel(entry, "declared")}</span>
                      <span>AppOps: {specialAccessEvidenceLabel(entry, "appOp")}</span>
                      <span>Declared components: {specialAccessEvidenceLabel(entry, "declaredComponents")}</span>
                      <span>Active components: {specialAccessEvidenceLabel(entry, "activeComponents")}</span>
                      <span>Evidence: {entry.evidence.map((evidence) => `${evidence.source} · ${evidence.scope}`).join(", ") || "Unknown"}</span>
                    </div>
                  ) : null}
                </li>
              ))}
            </ul>
          ) : <p>No special access rows match this search and state.</p>}

          <h4>{mode === "simple" ? "Requested permissions" : "Permission identifiers"}</h4>
          {report.permissions.state === "available" ? (
            permissions.length ? (
              <ul className="permission-list">
                {permissions.map((permission) => <PermissionRow key={permission.identifier} permission={permission} mode={mode} />)}
              </ul>
            ) : <p>No permissions match this search and state.</p>
          ) : (
            <p role="status">Permission list: {observationLabel(report.permissions)}. Android did not provide enough information to establish requested or grant states.</p>
          )}

          {mode === "advanced" ? (
            <section className="app-ops-list" aria-labelledby="app-ops-title">
              <h4 id="app-ops-title">AppOps modes</h4>
              {report.appOps.state === "available" ? (
                report.appOps.value.length ? (
                  <ul>
                    {report.appOps.value.map((operation) => (
                      <li key={`${operation.identifier}:${operation.scope}`}>
                        <code>{operation.identifier}</code>: {operation.mode} <small>({operation.scope}; {operation.evidence.source})</small>
                      </li>
                    ))}
                  </ul>
                ) : <p>Android returned no explicit AppOps entries. Missing entries are not treated as denied.</p>
              ) : <p role="status">AppOps: {observationLabel(report.appOps)}</p>}
              <ul className="permission-limitations">
                {report.limitations.map((limitation) => <li key={limitation}>{limitationLabel(limitation)}</li>)}
              </ul>
            </section>
          ) : null}
          {report.issues.length > 0 ? (
            <section className="permission-issue-list" aria-label="Inspection notes">
              <h4>Inspection notes</h4>
              <ul>
                {report.issues.map((issue) => (
                  <li key={issue}>
                    {mode === "advanced" ? <code>{issue}</code> : null}
                    {permissionIssueMessage(issue)}
                  </li>
                ))}
              </ul>
            </section>
          ) : null}
          {mode === "advanced" ? (
            <section className="permission-diagnostics" aria-label="Technical inspection diagnostics">
              <h4>Technical diagnostics</h4>
              {report.diagnostics.length > 0 ? (
                <ul>
                  {report.diagnostics.map((diagnostic, index) => (
                    <li key={`${diagnostic.operation}:${index}`}>
                      <code>{diagnostic.operation}</code>: {permissionProbeOutcomeLabel(diagnostic)}
                      {diagnostic.responseBytes === null
                        ? `; response size not retained (cap ${formatByteCount(diagnostic.maxOutputBytes)})`
                        : `; ${formatByteCount(diagnostic.responseBytes)} of ${formatByteCount(diagnostic.maxOutputBytes)} maximum`}
                      {diagnostic.malformedRows > 0 ? `; ${diagnostic.malformedRows} malformed row(s)` : ""}
                      {diagnostic.ambiguousRows > 0 ? `; ${diagnostic.ambiguousRows} conflicting row(s)` : ""}
                    </li>
                  ))}
                </ul>
              ) : <p>No probe diagnostics were recorded.</p>}
            </section>
          ) : null}
        </div>
      ) : null}
    </details>
  );
}

function PermissionRow({ permission, mode }: { permission: ApplicationPermission; mode: ViewingMode }) {
  return (
    <li>
      <strong>{mode === "advanced" ? permission.identifier : permissionLabel(permission.identifier)}</strong>
      <span>{mode === "advanced" ? `Request: ${permission.requestState} · Grant: ${permission.grantState}` : grantStateLabel(permission.grantState)}</span>
      {mode === "simple" ? <small>{permissionExplanation(permission.identifier)}</small> : (
        <small>Evidence: {permission.evidence.map((evidence) => `${evidence.source} · ${evidence.scope}`).join(", ") || "Unknown"}</small>
      )}
    </li>
  );
}

function permissionMatchesFilter(permission: ApplicationPermission, filter: "granted" | "denied" | "unknown"): boolean {
  if (filter === "granted") return permission.grantState === "granted";
  if (filter === "denied") return permission.grantState === "denied";
  return permission.grantState === "unknown" || permission.grantState === "unavailable" || permission.grantState === "unsupported";
}

function specialAccessMatchesFilter(entry: SpecialAccessObservation, filter: "granted" | "denied" | "unknown"): boolean {
  if (entry.state.state !== "available") return filter === "unknown";
  if (filter === "granted") return ["enabled", "configured", "exempt", "foregroundOnly"].includes(entry.state.value);
  if (filter === "denied") return ["denied", "notEnabled", "notConfigured", "notExempt"].includes(entry.state.value);
  return entry.state.value === "defaultMode";
}

function permissionLabel(identifier: string): string {
  const labels: Record<string, string> = {
    "android.permission.ACCESS_BACKGROUND_LOCATION": "Background location",
    "android.permission.ACCESS_COARSE_LOCATION": "Approximate location",
    "android.permission.ACCESS_FINE_LOCATION": "Precise location",
    "android.permission.CAMERA": "Camera",
    "android.permission.POST_NOTIFICATIONS": "Notifications",
    "android.permission.READ_CALENDAR": "Read calendar",
    "android.permission.WRITE_CALENDAR": "Change calendar",
    "android.permission.READ_CALL_LOG": "Read call history",
    "android.permission.READ_CONTACTS": "Read contacts",
    "android.permission.RECORD_AUDIO": "Microphone",
    "android.permission.READ_SMS": "Read text messages",
    "android.permission.SEND_SMS": "Send text messages",
    "android.permission.WRITE_CONTACTS": "Change contacts",
  };
  return labels[identifier] ?? "Additional Android permission";
}

function permissionExplanation(identifier: string): string {
  const explanations: Record<string, string> = {
    "android.permission.ACCESS_BACKGROUND_LOCATION": "Can access location while the app is not in use.",
    "android.permission.ACCESS_COARSE_LOCATION": "Can access approximate location.",
    "android.permission.ACCESS_FINE_LOCATION": "Can access precise location.",
    "android.permission.CAMERA": "Can use the device camera.",
    "android.permission.POST_NOTIFICATIONS": "Can post notifications when Android allows them.",
    "android.permission.READ_CALENDAR": "Can read calendar events.",
    "android.permission.WRITE_CALENDAR": "Can create or change calendar events.",
    "android.permission.READ_CALL_LOG": "Can read call history.",
    "android.permission.READ_CONTACTS": "Can read contacts.",
    "android.permission.RECORD_AUDIO": "Can record audio through the microphone.",
    "android.permission.READ_SMS": "Can read text messages.",
    "android.permission.SEND_SMS": "Can send text messages when Android permits it.",
    "android.permission.WRITE_CONTACTS": "Can create or change contacts.",
  };
  return explanations[identifier] ?? "Android-specific capability; its exact behavior depends on the platform and permission definition.";
}

function grantStateLabel(state: PermissionGrantState): string {
  switch (state) {
    case "granted": return "Granted by Android";
    case "denied": return "Denied by Android";
    case "notApplicable": return "Not requested";
    case "unavailable": return "Unavailable";
    case "unsupported": return "Unsupported";
    case "unknown": return "Unknown";
  }
}

function specialAccessTitle(kind: SpecialAccessObservation["kind"]): string {
  switch (kind) {
    case "overlay": return "Draw over other apps";
    case "accessibility": return "Accessibility service access";
    case "deviceAdministrator": return "Device administrator";
    case "notificationListener": return "Notification access";
    case "usageAccess": return "Usage history access";
    case "unknownApplicationInstall": return "Install apps from this source";
    case "vpn": return "Always-on VPN configuration";
    case "batteryOptimizationExemption": return "Battery optimization exemption";
  }
}

function specialAccessStateLabel(observation: SpecialAccessObservation["state"]): string {
  if (observation.state === "unavailable") return "Unavailable";
  if (observation.state === "unsupported") return "Unsupported";
  if (observation.state === "unknown") return "Unknown";
  switch (observation.value) {
    case "enabled": return "Enabled";
    case "notEnabled": return "Not enabled";
    case "denied": return "Denied by AppOps";
    case "foregroundOnly": return "Allowed while in the foreground";
    case "defaultMode": return "Default mode; effective access is not established";
    case "configured": return "Configured as the always-on provider";
    case "notConfigured": return "Not configured as the always-on provider";
    case "exempt": return "Listed as exempt";
    case "notExempt": return "Not listed as exempt";
  }
}

function specialAccessExplanation(entry: SpecialAccessObservation): string {
  switch (entry.kind) {
    case "overlay": return "AppOps mode reported by Android; Default does not establish allow or deny.";
    case "accessibility": return "Enabled service list for the selected Android profile.";
    case "deviceAdministrator": return "Active administrators reported for the selected Android profile.";
    case "notificationListener": return "Enabled notification listener list for the selected Android profile.";
    case "usageAccess": return "AppOps mode for access to app usage history.";
    case "unknownApplicationInstall": return "AppOps mode for requesting installation of other apps.";
    case "vpn": return "This reads the always-on provider setting; it does not prove an active VPN tunnel.";
    case "batteryOptimizationExemption": return "Android reports this allowlist at device scope; it is not attributed to one profile.";
  }
}

function specialAccessEvidenceLabel(
  entry: SpecialAccessObservation,
  field: "declared" | "appOp" | "declaredComponents" | "activeComponents",
): ReactNode {
  const appOpsBacked = ["overlay", "usageAccess", "unknownApplicationInstall"].includes(entry.kind);
  const componentBacked = ["accessibility", "deviceAdministrator", "notificationListener", "vpn"].includes(entry.kind);
  if (field === "declared" && entry.kind === "batteryOptimizationExemption") return "Not applicable";
  if (field === "appOp" && !appOpsBacked) return "Not applicable";
  if (field === "declaredComponents" && (!componentBacked || entry.kind === "batteryOptimizationExemption")) return "Not applicable";
  if (field === "activeComponents") {
    if (["overlay", "usageAccess", "unknownApplicationInstall", "batteryOptimizationExemption"].includes(entry.kind)) return "Not applicable";
    if (entry.kind === "vpn") return "Not observed";
  }
  switch (field) {
    case "declared": return observationLabel(entry.declared);
    case "appOp": return observationLabel(entry.appOp);
    case "declaredComponents": return observationLabel(entry.declaredComponents);
    case "activeComponents": return observationLabel(entry.activeComponents);
  }
}

function limitationLabel(limitation: string): string {
  switch (limitation) {
    case "androidTextOutputVariesByVersionAndOem": return "Text output can vary across Android versions and manufacturers.";
    case "specialServiceDeclarationMayBeUnobservable": return "Disabled or OEM-specific service declarations may not appear in package resolver output.";
    case "appOpsMayBeSharedByUid": return "AppOps may apply to a UID shared by multiple packages.";
    case "batteryOptimizationListIsDeviceWide": return "Battery optimization exemption evidence is device-wide.";
    case "alwaysOnVpnConfigurationDoesNotProveActiveTunnel": return "Always-on VPN configuration does not prove a VPN is currently connected.";
    default: return "Android may limit this information on this device or profile.";
  }
}

function permissionIssueMessage(issue: string): string {
  switch (issue) {
    case "packagePermissionDataUnavailable": return "Android did not provide package permission details; related states remain unknown.";
    case "packagePermissionDataMalformed": return "The package permission response could not be interpreted safely; related states remain unknown.";
    case "runtimePermissionDataUnavailable": return "Android did not include runtime permission details for this profile; affected grants remain unknown.";
    case "appOpsUnavailable": return "Android did not provide AppOps information for this application.";
    case "appOpsMalformed": return "Some AppOps rows could not be interpreted; other parsed rows remain available.";
    case "appOpsAmbiguousRows": return "Android reported conflicting modes for some AppOps; those modes are shown as unknown.";
    case "appOpsUnsupported": return "This Android version does not support the AppOps query used here.";
    case "accessibilitySettingsUnavailable": return "Accessibility service state was unavailable for this profile.";
    case "accessibilitySettingsMalformed": return "Accessibility settings used an unrecognized response format.";
    case "notificationListenerSettingsUnavailable": return "Notification listener state was unavailable for this profile.";
    case "notificationListenerSettingsMalformed": return "Notification listener settings used an unrecognized response format.";
    case "alwaysOnVpnSettingUnavailable": return "The always-on VPN setting was unavailable.";
    case "alwaysOnVpnSettingMalformed": return "The always-on VPN setting used an unrecognized response format.";
    case "devicePolicyDataUnavailable": return "Device administrator state was unavailable.";
    case "devicePolicyDataMalformed": return "Device policy data used an unrecognized response format.";
    case "batteryOptimizationDataUnavailable": return "Battery optimization exemption data was unavailable.";
    case "batteryOptimizationDataMalformed": return "Battery optimization data used an unrecognized response format.";
    case "platformOutputUnsupported": return "This Android version does not expose one of the inspected details.";
    case "responseFormatUnsupported": return "Android returned a format this version does not recognize; affected details remain unsupported.";
    case "probeTimedOut": return "An inspection section timed out; successful sections remain available.";
    case "responseLimitReached": return "An inspection response exceeded its safety limit; that section is unavailable while other results remain shown.";
    default: return "Android could not provide one or more inspection details.";
  }
}

function permissionProbeOutcomeLabel(diagnostic: ApplicationPermissionReport["diagnostics"][number]): string {
  switch (diagnostic.outcome) {
    case "available": return "available";
    case "partiallyParsed": return "partially parsed";
    case "unavailable": return "unavailable";
    case "unsupported": return "unsupported by Android";
    case "unsupportedFormat": return "unsupported response format";
    case "malformed": return "malformed response";
    case "responseLimitExceeded": return "response byte limit reached; ADB transfer stopped";
    case "resultLimitExceeded": return "parsed result limit reached";
    case "timedOut": return "timed out";
  }
}

function formatByteCount(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

function preferredLabel(metadata: ApplicationApkMetadata): string | null {
  const selected = metadata.labels.find((label) => label.locale === metadata.selectedLocale);
  const value = selected?.value;
  return value?.trim() ? value : null;
}

function labelStateLabel(state: string): string {
  switch (state) {
    case "missing": return "Missing";
    case "blank": return "Blank";
    case "whitespaceOnly": return "Whitespace only";
    case "unavailable": return "Unavailable";
    case "unsupported": return "Unsupported";
    default: return "Unknown";
  }
}

function iconStateLabel(state: ApplicationApkMetadata["icon"]["state"]): string {
  switch (state) {
    case "available": return "Available";
    case "missing": return "Missing";
    case "fullyTransparent": return "Fully transparent";
    case "unavailable": return "Unavailable";
    case "unsupported": return "Unsupported format or resource";
    case "unknown": return "Unknown";
  }
}

function observationLabel<T>(observation: { state: string; value?: T }): ReactNode {
  if (observation.state === "available") return String(observation.value);
  if (observation.state === "unavailable") return "Unavailable";
  if (observation.state === "unsupported") return "Unsupported";
  return "Unknown";
}

function profileLabel(user: AndroidUser): string {
  const kind = user.kind === "managedProfile" ? "Work profile"
    : user.kind === "primary" ? "Primary profile"
      : user.kind === "guest" ? "Guest profile"
        : user.kind === "restricted" ? "Restricted profile" : "Android profile";
  return `${kind} · user ${user.id}`;
}

function kindLabel(kind: ApplicationKind): string {
  switch (kind) {
    case "system": return "System";
    case "updatedSystem": return "Updated system";
    case "thirdParty": return "Third-party";
    case "unknown": return "Unknown";
  }
}

function enabledLabel(state: InstalledApplication["enabledState"]): string {
  switch (state) {
    case "default": return "Default";
    case "enabled": return "Enabled";
    case "disabled": return "Disabled";
    case "disabledByUser": return "Disabled by user";
    case "disabledUntilUsed": return "Disabled until used";
    case "unknown": return "Unknown";
  }
}

function launcherLabel(state: LauncherVisibility): string {
  switch (state) {
    case "visible": return "Launcher activity found";
    case "notVisible": return "No launcher activity found";
    case "unknown": return "Launcher visibility unknown";
    case "unsupported": return "Launcher query unsupported";
  }
}
