import { describe, expect, it } from "vitest";

import { sanitizeHtml } from "./sanitize-html.ts";

describe("sanitizeHtml()", () => {
  it("should sanitize the provided Html string.", () => {
    expect(sanitizeHtml("&<>\"'/hello")).toBe("&amp;&lt;&gt;&quot;&#39;&#x2F;hello");
  });
});
