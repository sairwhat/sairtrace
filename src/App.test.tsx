import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { App } from "./App";

describe("Phase 0 desktop shell", () => {
  it("identifies the application and explains the current feature boundary", () => {
    const markup = renderToStaticMarkup(<App />);

    expect(markup).toContain("SairTrace");
    expect(markup).toContain(
      "Android device discovery and inspection are not implemented in this build.",
    );
  });
});
