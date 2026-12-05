// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { toDeviceApiError } from "../deviceApi";
import { OperationErrorPanel } from "./OperationErrorPanel";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const diagnostic = {
  code: "outputLimitExceeded",
  operation: "readApk",
  stage: "scanMetadataInspection",
  retryAdvice: "notRecommended",
  partialResultsAvailable: true,
  outputStream: "stdout",
  observedBytes: 4097,
  limitBytes: 4096,
};

describe("OperationErrorPanel", () => {
  it("keeps Simple Mode actionable and understandable", () => {
    const error = toDeviceApiError({ code: "outputLimitExceeded", diagnostic }, {
      operation: "threatScan",
      stage: "scanPreflight",
    });
    render(<OperationErrorPanel error={error} mode="simple" />);

    expect(screen.getByText("Other results:").parentElement?.textContent).toContain("Completed sections remain available.");
    expect(screen.getByText(/Repeated retries are unlikely to help/)).toBeTruthy();
    expect(screen.queryByText("Technical diagnostics")).toBeNull();
  });

  it("shows structured details and copies only sanitized diagnostic fields in Advanced Mode", async () => {
    const user = userEvent.setup();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(window.navigator, "clipboard", { value: { writeText }, configurable: true });
    vi.stubGlobal("navigator", window.navigator);
    expect(window.navigator.clipboard.writeText).toBe(writeText);
    const error = toDeviceApiError({ code: "outputLimitExceeded", diagnostic });
    render(<OperationErrorPanel error={error} mode="advanced" />);
    await user.click(screen.getByText("Technical diagnostics"));
    expect(screen.getByText("scanMetadataInspection", { selector: "code" })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Copy sanitized diagnostics" }));

    expect(writeText).toHaveBeenCalledWith(expect.stringContaining("Observed bytes: 4097"));
    expect(writeText.mock.calls[0][0]).not.toMatch(/serial|package|raw/i);
    expect(await screen.findByRole("button", { name: "Copied" })).toBeTruthy();
  });
});
