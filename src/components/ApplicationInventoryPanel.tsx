import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  listApplicationUsers,
  readApplicationInventory,
  readApplicationMetadata,
  type AndroidUser,
  type ApplicationApkMetadata,
  type ApplicationInventory,
  type ApplicationKind,
  type InstalledApplication,
  type LauncherVisibility,
} from "../applicationApi";
import { cancelDeviceOperation, DeviceApiError, toDeviceApiError } from "../deviceApi";
import { StatePanel } from "./StatePanel";

const PAGE_SIZE = 100;

type BusyState = "profiles" | "inventory" | "metadata" | null;
type KindFilter = "all" | ApplicationKind;
type LauncherFilter = "all" | LauncherVisibility;

export function ApplicationInventoryPanel({
  deviceId,
  sessionRevision,
}: {
  deviceId: number | null;
  sessionRevision: number | null;
}) {
  const hasSelectedSession = deviceId !== null && sessionRevision !== null;
  const sessionKey = hasSelectedSession ? `${deviceId}:${sessionRevision}` : "none";
  const sessionKeyRef = useRef(sessionKey);
  sessionKeyRef.current = sessionKey;
  const [users, setUsers] = useState<AndroidUser[]>([]);
  const [userId, setUserId] = useState<number | null>(null);
  const [inventory, setInventory] = useState<ApplicationInventory | null>(null);
  const [apkMetadata, setApkMetadata] = useState<ApplicationApkMetadata | null>(null);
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
    const requestSession = sessionKey;
    const operationId = makeOperationId();
    activeOperation.current = operationId;
    try {
      const snapshot = await listApplicationUsers(operationId);
      if (sessionKeyRef.current !== requestSession) return;
      if (snapshot.deviceId !== deviceId || snapshot.sessionRevision !== sessionRevision) {
        setError(new DeviceApiError("selectionExpired", "The selected device connection changed. Select it again."));
        setUsers([]);
        setInventory(null);
        setApkMetadata(null);
        return;
      }
      setUsers(snapshot.users);
      setUserId((current) =>
        current !== null && snapshot.users.some((user) => user.id === current) ? current : null,
      );
      setInventory(null);
      setApkMetadata(null);
      setSelectedPackageId(null);
    } catch (cause) {
      if (sessionKeyRef.current === requestSession) {
        setUsers([]);
        setInventory(null);
        setApkMetadata(null);
        setError(toDeviceApiError(cause));
      }
    } finally {
      if (activeOperation.current === operationId) {
        activeOperation.current = null;
        busyRef.current = false;
        setBusy(null);
      }
    }
  }, [deviceId, hasSelectedSession, makeOperationId, sessionKey, sessionRevision]);

  useEffect(() => {
    busyRef.current = false;
    activeOperation.current = null;
    setBusy(null);
    setUsers([]);
    setUserId(null);
    setInventory(null);
    setApkMetadata(null);
    setSelectedPackageId(null);
    setError(null);
    setPage(0);
    if (hasSelectedSession) void loadProfiles();
    return () => {
      const operationId = activeOperation.current;
      if (operationId) {
        activeOperation.current = null;
        busyRef.current = false;
        void cancelDeviceOperation(operationId).catch(() => undefined);
      }
    };
  }, [hasSelectedSession, loadProfiles, sessionKey]);

  const refreshInventory = async () => {
    if (!hasSelectedSession || userId === null || busyRef.current) return;
    busyRef.current = true;
    setBusy("inventory");
    setError(null);
    setInventory(null);
    setApkMetadata(null);
    setSelectedPackageId(null);
    setPage(0);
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
        setError(new DeviceApiError("selectionExpired", "The selected device or profile changed. Refresh and try again."));
        return;
      }
      setInventory(nextInventory);
    } catch (cause) {
      if (sessionKeyRef.current === requestSession) setError(toDeviceApiError(cause));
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
      setError(new DeviceApiError("internal", "The inventory request could not be cancelled."));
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
        setError(new DeviceApiError("selectionExpired", "The selected device, profile, or package changed. Select it again."));
        return;
      }
      setApkMetadata(metadata);
    } catch (cause) {
      if (sessionKeyRef.current === requestSession && metadataTargetRef.current === requestTarget) {
        setError(toDeviceApiError(cause));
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
    if (busyRef.current && busyStateRef.current === "metadata" && activeOperation.current) {
      void cancelDeviceOperation(activeOperation.current).catch(() => undefined);
    }
    setApkMetadata(null);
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
          <p className="eyebrow">READ-ONLY APPLICATION INVENTORY</p>
          <h2 id="inventory-title">Installed applications</h2>
          <p>Package identifiers and Android package-manager data for the selected profile.</p>
        </div>
        <div className="inventory-actions">
          {busy ? <button className="button-secondary" onClick={() => void cancel()} type="button">Cancel request</button> : null}
          <button className="button-secondary" disabled={busy !== null} onClick={() => void loadProfiles()} type="button">
            Refresh profiles
          </button>
        </div>
      </header>

      {error ? <div className="device-error" role="alert">{error.message}</div> : null}

      <div className="inventory-profile-row">
        <label htmlFor="inventory-user">Android profile</label>
        <select
          id="inventory-user"
          disabled={busy !== null || users.length === 0}
          onChange={(event) => {
            const nextUserId = event.currentTarget.value === "" ? null : Number(event.currentTarget.value);
            setUserId(Number.isInteger(nextUserId) && nextUserId !== null ? nextUserId : null);
            setInventory(null);
            setSelectedPackageId(null);
            setApkMetadata(null);
          }}
          value={userId ?? ""}
        >
          <option value="">Choose a profile</option>
          {users.map((user) => <option key={user.id} value={user.id}>{profileLabel(user)}</option>)}
        </select>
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

      {inventory ? (
        <>
          {inventory.completeness === "partial" ? (
            <div className="inventory-notice" role="status">
              Some package details or launcher data could not be read. Fields marked Unknown remain unknown.
              {inventory.issues.includes("packageDetailsUnavailable") ? <span> Package details are unavailable from this Android response.</span> : null}
              {inventory.issues.includes("launcherQueryUnavailable") ? <span> Launcher visibility is unknown because the package-manager query was unavailable.</span> : null}
            </div>
          ) : null}
          {inventory.issues.includes("packageManagerVisibilityMayBeLimited") ? (
            <p className="inventory-coverage-note" role="note">
              This list reflects packages visible to Android’s package manager for this profile and the ADB shell. Android version and profile visibility rules can limit results.
            </p>
          ) : null}

          <div className="inventory-filters" aria-label="Application inventory filters">
            <label>
              <span>Search package ID or loaded app name</span>
              <input onChange={(event) => { setSearch(event.currentTarget.value); setPage(0); }} placeholder="package or app name" type="search" value={search} />
            </label>
            <label>
              <span>Application type</span>
              <select onChange={(event) => { setKindFilter(event.currentTarget.value as KindFilter); setPage(0); }} value={kindFilter}>
                <option value="all">All types</option>
                <option value="system">System</option>
                <option value="updatedSystem">Updated system</option>
                <option value="thirdParty">Third-party</option>
                <option value="unknown">Unknown</option>
              </select>
            </label>
            <label>
              <span>Launcher activity</span>
              <select onChange={(event) => { setLauncherFilter(event.currentTarget.value as LauncherFilter); setPage(0); }} value={launcherFilter}>
                <option value="all">All states</option>
                <option value="visible">Found</option>
                <option value="notVisible">Not found</option>
                <option value="unknown">Unknown</option>
                <option value="unsupported">Unsupported</option>
              </select>
            </label>
            <label>
              <span>Sort</span>
              <select onChange={(event) => setSortOrder(event.currentTarget.value as typeof sortOrder)} value={sortOrder}>
                <option value="packageIdAsc">Package ID A to Z</option>
                <option value="packageIdDesc">Package ID Z to A</option>
              </select>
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
                <ul className="application-list" aria-label="Installed applications">
                  {pageApplications.map((application) => (
                    <li key={application.packageId}>
                      <button
                        aria-pressed={selectedPackageId === application.packageId}
                        className={`application-row${selectedPackageId === application.packageId ? " is-selected" : ""}`}
                        onClick={() => setSelectedPackageId(application.packageId)}
                        type="button"
                      >
                        <span className="application-row-id">
                          {application.packageId === selectedPackageId && apkMetadata
                            ? preferredLabel(apkMetadata) || application.packageId
                            : application.packageId}
                        </span>
                        <span className="application-row-meta">
                          <span>{kindLabel(application.kind)}</span>
                          <span>{launcherLabel(application.launcherVisibility)}</span>
                        </span>
                      </button>
                    </li>
                  ))}
                </ul>
                <div className="inventory-pagination">
                  <button className="button-secondary" disabled={page === 0} onClick={() => setPage((value) => Math.max(0, value - 1))} type="button">Previous</button>
                  <span>Page {page + 1} of {pageCount}</span>
                  <button className="button-secondary" disabled={page + 1 >= pageCount} onClick={() => setPage((value) => Math.min(pageCount - 1, value + 1))} type="button">Next</button>
                </div>
              </div>
              {selectedApplication ? (
                <ApplicationDetails
                  application={selectedApplication}
                  profile={inventory.user}
                  metadata={apkMetadata?.packageId === selectedApplication.packageId ? apkMetadata : null}
                  metadataBusy={busy === "metadata"}
                  disabled={busy !== null}
                  onReadMetadata={() => void loadApkMetadata()}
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

function ApplicationDetails({
  application,
  profile,
  metadata,
  metadataBusy,
  disabled,
  onReadMetadata,
}: {
  application: InstalledApplication;
  profile: AndroidUser;
  metadata: ApplicationApkMetadata | null;
  metadataBusy: boolean;
  disabled: boolean;
  onReadMetadata: () => void;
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
      <p className="eyebrow">PACKAGE DETAILS</p>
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
      {metadata ? <ApkResourceDetails metadata={metadata} label={label} /> : null}
      <dl className="detail-list">
        {rows.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}
      </dl>
      {application.launcherVisibility === "notVisible" ? (
        <p className="application-detail-note">No launcher activity was returned for this profile. This alone is not a risk finding.</p>
      ) : null}
    </aside>
  );
}

function ApkResourceDetails({ metadata, label }: { metadata: ApplicationApkMetadata; label: string | null }) {
  const labelState = metadata.labels.find((entry) => entry.locale === metadata.selectedLocale)?.state ?? "missing";
  return (
    <div className="apk-resource-details">
      <p><strong>Application label:</strong> {label || labelStateLabel(labelState)} <span>({metadata.selectedLocale || "default locale"})</span></p>
      {metadata.labels.some((entry) => entry.state === "blank" || entry.state === "whitespaceOnly") ? (
        <p className="application-detail-note">At least one locale has an explicitly blank or whitespace-only label. This is a metadata observation, not a risk finding.</p>
      ) : null}
      <p><strong>Icon:</strong> {iconStateLabel(metadata.icon.state)}{metadata.icon.adaptive ? " · adaptive" : ""}</p>
      {metadata.labels.length > 0 ? (
        <details>
          <summary>Localized labels ({metadata.labels.length})</summary>
          <ul>
            {metadata.labels.map((entry) => (
              <li key={entry.locale || "default"}>
                <span>{entry.locale || "Default"}: </span>
                {entry.state === "available" && entry.value
                  ? entry.value
                  : labelStateLabel(entry.state)}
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
    </div>
  );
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
