// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import { PreviewApp } from "./PreviewApp";

afterEach(() => {
  cleanup();
  window.history.replaceState(null, "", "/");
});

describe("isolated interface preview", () => {
  it("keeps the synthetic-data warning visible and supports state and theme review", async () => {
    const user = userEvent.setup();
    render(<PreviewApp />);

    expect(screen.getByText(/synthetic fixture data/i)).toBeTruthy();
    expect(screen.getByText(/never reads ADB and is not present in the desktop build/i)).toBeTruthy();
    await user.selectOptions(screen.getByLabelText("Review state"), "findings");
    expect(screen.getByRole("heading", { name: "Threat detection" })).toBeTruthy();
    expect(screen.getByText(/synthetic demonstration values/i)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Light theme" }));
    expect(document.querySelector(".preview-stage")?.getAttribute("data-theme")).toBe("light");
  });

  it("shows package details from the synthetic inventory and an explicit unavailable scan state", async () => {
    const user = userEvent.setup();
    render(<PreviewApp />);
    await user.click(screen.getByRole("button", { name: /Sample Reader/ }));
    expect(screen.getByRole("heading", { name: "Sample Reader" })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Advanced" }));
    expect(screen.getByText(/fixture data only/i)).toBeTruthy();

    await user.selectOptions(screen.getByLabelText("Review state"), "error");
    expect(screen.getByRole("alert").textContent).toContain("Sample response unavailable");
  });
});
