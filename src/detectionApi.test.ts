import { beforeEach, describe, expect, it, vi } from "vitest";
import { runThreatScan, type ThreatScanProgress } from "./detectionApi";

const bridge = vi.hoisted(() => ({ invoke: vi.fn(), channel: null as { onmessage?: (value: unknown) => void } | null }));

vi.mock("@tauri-apps/api/core", () => ({
  invoke: bridge.invoke,
  Channel: class {
    onmessage?: (value: unknown) => void;
    constructor() { bridge.channel = this; }
  },
}));

beforeEach(() => {
  bridge.invoke.mockReset();
  bridge.channel = null;
});

describe("threat scan IPC contract", () => {
  it("sends a typed request with a command-scoped progress channel", async () => {
    bridge.invoke.mockResolvedValue({ scan: "complete" });
    const onProgress = vi.fn();
    const result = await runThreatScan("scan-1", 12, 4, 0, "smart", onProgress);
    const [command, args] = bridge.invoke.mock.calls[0] as [string, Record<string, unknown>];

    expect(command).toBe("run_threat_scan");
    expect(args.request).toEqual({
      operationId: "scan-1",
      deviceId: 12,
      sessionRevision: 4,
      userId: 0,
      strategy: "smart",
    });
    expect(args.onProgress).toBe(bridge.channel);
    expect(result).toEqual({ scan: "complete" });

    const progress = { operationId: "scan-1", stage: "inventory" } as ThreatScanProgress;
    bridge.channel?.onmessage?.(progress);
    expect(onProgress).toHaveBeenCalledWith(progress);
  });
});
