import { describe, expect, it } from "vitest";

import { HttpResponseStatus } from "../../http/response/http-response-status.enum.ts";
import { MethodNotAllowedError } from "./method-not-allowed.error.ts";

describe("Method Not Allowed Error", () => {
  describe("constructor", () => {
    it("should instantiate a new Method Not Allowed Error.", () => {
      expect(new MethodNotAllowedError("Method Not Allowed Error.")).toStrictEqual<Partial<MethodNotAllowedError>>(
        expect.objectContaining<Partial<MethodNotAllowedError>>({
          description: "Method Not Allowed Error.",
          error: "method_not_allowed",
          name: "MethodNotAllowedError",
          status: HttpResponseStatus.MethodNotAllowed,
        }),
      );
    });
  });
});
