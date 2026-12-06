import { useCallback, useEffect, useRef, useState } from "react";
import {
  cancelDeviceOperation,
  clearDeviceSelection,
  DeviceApiError,
  isDesktopShell,
  readSelectedDeviceMetadata,
  refreshDevices,
  selectDevice,
  toDeviceApiError,
  type DeviceMetadata,
  type DeviceSnapshot,
  type DeviceSummary,
  type MetadataField,
} from "../deviceApi";
import { StatePanel } from "./StatePanel";
import { OperationErrorPanel } from "./OperationErrorPanel";

const CONNECTION_POLL_MS = 5_000;

export type DeviceSessionView = { revision: number | null; selectedDeviceId: number | null };

export function DevicePanel({
  monitoring = true,
  onSessionChange,
  onSnapshotChange,
  onMetadataChange,
  mode = "simple",
}: {
  monitoring?: boolean;
  onSessionChange?: (session: DeviceSessionView) => void;
  onSnapshotChange?: (snapshot: DeviceSnapshot | null) => void;
  onMetadataChange?: (metadata: DeviceMetadata | null) => void;
  mode?: "simple" | "advanced";
}) {
  const desktopShell = isDesktopShell();
  const [snapshot, setSnapshot] = useState<DeviceSnapshot | null>(null);
  const [metadata, setMetadata] = useState<DeviceMetadata | null>(null);
  const [error, setError] = useState<DeviceApiError | null>(null);
  const [authorized, setAuthorized] = useState(false);
  const [busy, setBusy] = useState<"refresh" | "metadata" | null>(null);
  const activeOperation = useRef<string | null>(null);
  const busyRef = useRef(false);
  const operationSequence = useRef(0);
  const snapshotRevision = useRef<number | null>(null);

  const makeOperationId = useCallback(() => {
    operationSequence.current += 1;
    return `op-${Date.now()}-${operationSequence.current}`;
  }, []);

  const refresh = useCallback(
    async (background = false) => {
      if (!desktopShell || busyRef.current) return;
      busyRef.current = true;
      setBusy("refresh");
      setError(null);
      const operationId = makeOperationId();
      activeOperation.current = operationId;

      try {
        const nextSnapshot = await refreshDevices(operationId);
        if (
          snapshotRevision.current !== null &&
          snapshotRevision.current !== nextSnapshot.revision
        ) {
          setMetadata(null);
          setAuthorized(false);
        }
        snapshotRevision.current = nextSnapshot.revision;
        setSnapshot(nextSnapshot);
        setError(null);
      } catch (cause) {
        const nextError = toDeviceApiError(cause, { operation: "deviceDiscovery", stage: "deviceDiscovery" });
        if (!(background && (nextError.code === "cancelled" || nextError.code === "busy"))) {
          setError(nextError);
          setAuthorized(false);
          snapshotRevision.current = null;
          setSnapshot(null);
          setMetadata(null);
        }
      } finally {
        if (activeOperation.current === operationId) {
          activeOperation.current = null;
          busyRef.current = false;
          setBusy(null);
        }
      }
    },
    [desktopShell, makeOperationId],
  );

  useEffect(() => {
    if (!desktopShell || !monitoring) return;
    void refresh();
    const timer = window.setInterval(() => void refresh(true), CONNECTION_POLL_MS);
    return () => {
      window.clearInterval(timer);
      const operationId = activeOperation.current;
      if (operationId) void cancelDeviceOperation(operationId).catch(() => undefined);
    };
  }, [desktopShell, monitoring, refresh]);

  useEffect(() => {
    onSessionChange?.({
      revision: snapshot?.revision ?? null,
      selectedDeviceId: snapshot?.selected ?? null,
    });
  }, [onSessionChange, snapshot?.revision, snapshot?.selected]);

  useEffect(() => {
    onSnapshotChange?.(snapshot);
  }, [onSnapshotChange, snapshot]);

  useEffect(() => {
    onMetadataChange?.(metadata);
  }, [metadata, onMetadataChange]);

  useEffect(
    () => () => {
      const operationId = activeOperation.current;
      if (operationId) void cancelDeviceOperation(operationId).catch(() => undefined);
      if (desktopShell) void clearDeviceSelection().catch(() => undefined);
    },
    [desktopShell],
  );

  const cancelActive = async () => {
    const operationId = activeOperation.current;
    if (!operationId) return;
    try {
      await cancelDeviceOperation(operationId);
    } catch {
      setError(new DeviceApiError("internal", "The request could not be cancelled."));
    }
  };

  const chooseDevice = async (device: DeviceSummary) => {
    if (!snapshot || !authorized || !isSelectable(device)) return;
    setError(null);
    setMetadata(null);
    try {
      const selected = await selectDevice(device.id, snapshot.revision, true);
      setSnapshot({ ...snapshot, selected: selected.deviceId });
    } catch (cause) {
      const nextError = toDeviceApiError(cause, { operation: "deviceDiscovery", stage: "deviceDiscovery" });
      setError(nextError);
      setAuthorized(false);
      if (nextError.code === "selectionExpired") void refresh(true);
    }
  };

  const setAuthorization = async (value: boolean) => {
    if (value) {
      setAuthorized(true);
      return;
    }
    try {
      await clearDeviceSelection();
      setAuthorized(false);
      snapshotRevision.current = snapshot?.revision ?? null;
      setSnapshot((current) => (current ? { ...current, selected: null } : current));
      setMetadata(null);
    } catch (cause) {
      setError(toDeviceApiError(cause, { operation: "deviceDiscovery", stage: "deviceDiscovery" }));
    }
  };

  const readMetadata = async () => {
    if (!snapshot?.selected || !authorized || busyRef.current) return;
    busyRef.current = true;
    setBusy("metadata");
    setError(null);
    const operationId = makeOperationId();
    activeOperation.current = operationId;
    try {
      setMetadata(await readSelectedDeviceMetadata(operationId));
    } catch (cause) {
      setMetadata(null);
      const nextError = toDeviceApiError(cause, { operation: "deviceMetadata", stage: "deviceMetadata" });
      setError(nextError);
      setAuthorized(false);
      if (nextError.code === "selectionExpired") void refresh(true);
    } finally {
      if (activeOperation.current === operationId) {
        activeOperation.current = null;
        busyRef.current = false;
        setBusy(null);
      }
    }
  };

  if (!desktopShell) {
    return (
      <section className="device-card" aria-labelledby="device-panel-title">
        <StatePanel
          description="Device discovery runs only in the installed desktop application, where the native Rust service can validate the official Android SDK Platform-Tools installation."
          kind="unavailable"
          title="Open the SairTrace desktop app to connect a device"
        />
      </section>
    );
  }

  return (
    <section className="device-card" aria-labelledby="device-panel-title">
      <header className="device-card-header">
        <div>
          <h2 id="device-panel-title">Device connection</h2>
          <p>Connection status is checked every five seconds while this view is open.</p>
        </div>
        <div className="device-actions">
          {busy ? (
            <button className="button-secondary" onClick={() => void cancelActive()} type="button">
              Cancel request
            </button>
          ) : null}
          <button
            className="button-primary"
            disabled={busy !== null}
            onClick={() => void refresh()}
            type="button"
          >
            {busy === "refresh" ? "Checking…" : "Refresh devices"}
          </button>
        </div>
      </header>

      {error ? (
        <>
          <OperationErrorPanel error={error} mode={mode} />
          {error.code === "adbNotFound" ? <AdbSetupInstructions /> : null}
        </>
      ) : null}

      {snapshot ? (
        <>
          <p className="adb-version">
            ADB {snapshot.tool.version} <span>·</span> discovered from {sourceLabel(snapshot.tool.source)}
          </p>
          {snapshot.devices.length === 0 ? (
            <div className="device-empty" role="status">
              <strong>No devices are connected.</strong>
              <span>Connect an Android device by USB or start a local emulator, then refresh.</span>
              <span>For USB, enable Developer options and USB debugging, then approve the prompt on the unlocked device. When finished, use “Revoke USB debugging authorizations” in Developer options.</span>
            </div>
          ) : (
            <ul className="device-list" aria-label="Connected devices">
              {snapshot.devices.map((device, index) => (
                <DeviceRow
                  authorized={authorized}
                  device={device}
                  index={index}
                  key={device.id}
                  onSelect={() => void chooseDevice(device)}
                  selected={snapshot.selected === device.id}
                />
              ))}
            </ul>
          )}

          <label className="authorization-check">
            <input
              checked={authorized}
              onChange={(event) => void setAuthorization(event.currentTarget.checked)}
              type="checkbox"
            />
            <span>I own or am authorized by the owner to inspect the device I select.</span>
          </label>

          {snapshot.selected && authorized ? (
            <section className="metadata-section" aria-labelledby="metadata-heading">
              <div className="metadata-heading-row">
                <div>
                  <h3 id="metadata-heading">Selected device metadata</h3>
                </div>
                <button
                  className="button-secondary"
                  disabled={busy !== null}
                  onClick={() => void readMetadata()}
                  type="button"
                >
                  {busy === "metadata" ? "Reading…" : "Read metadata"}
                </button>
              </div>
              {metadata ? <MetadataDetails metadata={metadata} /> : (
                <p className="metadata-placeholder">Metadata is read only when you request it.</p>
              )}
            </section>
          ) : null}
        </>
      ) : error ? null : (
        <StatePanel
          description="Validating the configured Android SDK Platform-Tools executable and checking the current device list."
          kind="loading"
          title="Checking for ADB and connected devices"
        />
      )}
    </section>
  );
}

function DeviceRow({
  authorized,
  device,
  index,
  onSelect,
  selected,
}: {
  authorized: boolean;
  device: DeviceSummary;
  index: number;
  onSelect: () => void;
  selected: boolean;
}) {
  const selectable = isSelectable(device);
  return (
    <li className={`device-row${selected ? " is-selected" : ""}`}>
      <div className="device-row-copy">
        <div className="device-row-title">
          <strong>Device {index + 1}</strong>
          <span className={`device-status device-status--${device.state}`}>{stateLabel(device.state)}</span>
        </div>
        <p>
          {device.modelHint ?? device.productHint ?? transportLabel(device.transport)}
          {device.modelHint && device.productHint ? ` · ${device.productHint}` : ""}
          <span className="device-identity-hint"> · ID {device.identityHint}</span>
        </p>
        {!selectable ? <span className="device-row-help">{deviceHelp(device)}</span> : null}
      </div>
      <button
        className={selected ? "button-secondary" : "button-primary"}
        disabled={!authorized || !selectable}
        onClick={onSelect}
        type="button"
      >
        {selected ? "Selected" : "Select"}
      </button>
    </li>
  );
}

function MetadataDetails({ metadata }: { metadata: DeviceMetadata }) {
  const rows: Array<{ label: string; field: MetadataField }> = [
    { label: "Manufacturer", field: metadata.manufacturer },
    { label: "Model", field: metadata.model },
    { label: "Android version", field: metadata.androidRelease },
    { label: "Android API level", field: metadata.apiLevel },
  ];
  return (
    <dl className="device-metadata">
      {rows.map(({ label, field }) => (
        <div key={label}>
          <dt>{label}</dt>
          <dd>{field.state === "available" ? field.value : `Unavailable (${field.reason})`}</dd>
        </div>
      ))}
    </dl>
  );
}

function AdbSetupInstructions() {
  return (
    <div className="adb-setup" aria-label="ADB setup instructions">
      <strong>Set up Android SDK Platform-Tools</strong>
      <ol>
        <li>Install Android SDK Platform-Tools using Android Studio’s SDK Manager, or download it from the official Android Developers Platform-Tools page.</li>
        <li>Keep it in the standard Android SDK folder, or set <code>ANDROID_SDK_ROOT</code> to your SDK folder.</li>
        <li>Restart SairTrace and choose Refresh devices. SairTrace does not download or bundle ADB.</li>
      </ol>
    </div>
  );
}

function isSelectable(device: DeviceSummary): boolean {
  return (
    device.state === "ready" &&
    device.sessionIdentityAvailable &&
    (device.transport === "usb" || device.transport === "emulator")
  );
}

function stateLabel(state: DeviceSummary["state"]): string {
  switch (state) {
    case "ready": return "Ready";
    case "unauthorized": return "Authorization needed";
    case "offline": return "Offline";
    case "unsupported": return "Unsupported state";
  }
}

function transportLabel(transport: DeviceSummary["transport"]): string {
  switch (transport) {
    case "usb": return "USB device";
    case "emulator": return "Local emulator";
    case "networkUnsupported": return "Network connection";
    case "unknown": return "Device connection";
  }
}

function deviceHelp(device: DeviceSummary): string {
  if (device.state === "ready" && !device.sessionIdentityAvailable) {
    return "This ADB response has no stable connection ID. Update Android SDK Platform-Tools to select it safely.";
  }
  if (device.transport === "networkUnsupported") {
    return "Wireless and network ADB are not supported in this phase. Connect by USB or use a local emulator.";
  }
  switch (device.state) {
    case "unauthorized": return "Unlock the device, approve its USB debugging prompt, then refresh.";
    case "offline": return "Reconnect the USB cable, unlock the device, then refresh.";
    case "unsupported": return "This ADB state cannot be inspected in this phase.";
    case "ready": return "This connection type is not supported in this phase.";
  }
}

function sourceLabel(source: string): string {
  switch (source) {
    case "androidSdkRoot": return "ANDROID_SDK_ROOT";
    case "androidHome": return "ANDROID_HOME";
    default: return "the standard SDK location";
  }
}
