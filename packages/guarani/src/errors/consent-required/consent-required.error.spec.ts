import { describe, expect, it } from "vitest";

import { HttpResponseStatus } from "../../http/response/http-response-status.enum.ts";
import { ConsentRequiredError } from "./consent-required.error.ts";

describe("Consent Required Error", () => {
  describe("constructor", () => {
    it("should instantiate a new Consent Required Error.", () => {
      expect(new ConsentRequiredError("Consent Required Error.")).toStrictEqual<Partial<ConsentRequiredError>>(
        expect.objectContaining<Partial<ConsentRequiredError>>({
          description: "Consent Required Error.",
          error: "consent_required",
          name: "ConsentRequiredError",
          status: HttpResponseStatus.Forbidden,
        }),
      );
    });
  });
});
