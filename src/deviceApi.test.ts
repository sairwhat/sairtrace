import { describe, expect, it } from "vitest";
import { toDeviceApiError } from "./deviceApi";

describe("device error diagnostics", () => {
  it("retains fixed operation and bounded response details from native IPC", () => {
    const error = toDeviceApiError({
      code: "outputLimitExceeded",
      message: "ADB output exceeded its safety limit.",
      diagnostic: {
        operation: "readApk",
        outputStream: "stdout",
        observedBytes: 67_108_865,
        limitBytes: 67_108_864,
      },
    });

    expect(error.diagnostic).toEqual({
      operation: "readApk",
      outputStream: "stdout",
      observedBytes: 67_108_865,
      limitBytes: 67_108_864,
    });
  });

  it("discards malformed diagnostic fields from untrusted IPC errors", () => {
    const error = toDeviceApiError({
      code: "malformedResponse",
      message: "ADB returned an unexpected format.",
      diagnostic: {
        operation: "raw shell command",
        outputStream: "stdout",
        observedBytes: Number.MAX_SAFE_INTEGER + 1,
        limitBytes: -1,
      },
    });

    expect(error.diagnostic).toBeUndefined();
  });
});
