import { describe, expect, it } from "vitest";
import { toDeviceApiError } from "./deviceApi";

describe("structured device errors", () => {
  it("retains typed operation, stage, retry advice and bounded output measurements", () => {
    const error = toDeviceApiError({
      code: "outputLimitExceeded",
      message: "untrusted raw ADB output must not be displayed",
      diagnostic: {
        code: "outputLimitExceeded",
        operation: "readApk",
        stage: "scanMetadataInspection",
        retryAdvice: "notRecommended",
        partialResultsAvailable: true,
        outputStream: "stdout",
        observedBytes: 67_108_865,
        limitBytes: 67_108_864,
      },
    });

    expect(error.code).toBe("outputLimitExceeded");
    expect(error.message).toContain("safety limit");
    expect(error.message).not.toContain("untrusted raw");
    expect(error.diagnostic).toEqual({
      code: "outputLimitExceeded",
      operation: "readApk",
      stage: "scanMetadataInspection",
      retryAdvice: "notRecommended",
      partialResultsAvailable: true,
      outputStream: "stdout",
      observedBytes: 67_108_865,
      limitBytes: 67_108_864,
    });
  });

  it("recovers a bounded structured Rust error when Tauri rejects it as JSON text", () => {
    const error = toDeviceApiError(JSON.stringify({
      code: "outputLimitExceeded",
      message: "untrusted response text",
      diagnostic: {
        code: "outputLimitExceeded",
        operation: "readApk",
        stage: "scanMetadataInspection",
        retryAdvice: "notRecommended",
        partialResultsAvailable: true,
        outputStream: "stdout",
        observedBytes: 4_194_305,
        limitBytes: 4_194_304,
      },
    }));

    expect(error.code).toBe("outputLimitExceeded");
    expect(error.diagnostic?.observedBytes).toBe(4_194_305);
    expect(error.message).not.toContain("untrusted response");
  });

  it("rejects malformed or unbounded diagnostic fields from untrusted IPC", () => {
    const error = toDeviceApiError({
      code: "malformedResponse",
      message: "raw",
      diagnostic: {
        code: "malformedResponse",
        operation: "raw shell command",
        stage: "all",
        retryAdvice: "send-output",
        partialResultsAvailable: true,
        outputStream: "stdout",
        observedBytes: Number.MAX_SAFE_INTEGER + 1,
        limitBytes: -1,
      },
    }, { operation: "permissionInspection", stage: "permissionInspection" });

    expect(error.diagnostic).toEqual({
      code: "malformedResponse",
      operation: "permissionInspection",
      stage: "permissionInspection",
      retryAdvice: "notRecommended",
      partialResultsAvailable: false,
    });
    expect(error.message).not.toContain("raw");
  });

  it("identifies Tauri capability failures without suggesting device refresh", () => {
    const error = toDeviceApiError("Command run_threat_scan not allowed by capabilities.", {
      operation: "threatScan",
      stage: "scanPreflight",
    });

    expect(error.code).toBe("ipcPermissionDenied");
    expect(error.message).toContain("desktop operation");
    expect(error.message).not.toMatch(/refresh|connection/i);
    expect(error.diagnostic?.stage).toBe("scanPreflight");
  });

  it("does not confuse an ADB permission error with a Tauri capability rejection", () => {
    const error = toDeviceApiError("ADB permission denied while reading the package manager", {
      operation: "inventoryRead",
      stage: "inventoryRead",
    });

    expect(error.code).toBe("internal");
    expect(error.code).not.toBe("ipcPermissionDenied");
    expect(error.message).not.toMatch(/refresh the connection/i);
  });

  it("does not recommend repeating deterministic parsing or safety-bound failures", () => {
    for (const code of ["malformedResponse", "outputLimitExceeded", "apkLimitExceeded"]) {
      const error = toDeviceApiError({ code }, { operation: "apkMetadataExtraction", stage: "apkMetadataExtraction" });
      expect(error.diagnostic?.retryAdvice).toBe("notRecommended");
      expect(error.message).not.toMatch(/refresh the connection/i);
    }
  });
});
