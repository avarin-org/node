import { describe, expect, it } from "vitest";

import { HttpResponseStatus } from "../../http/response/http-response-status.enum.ts";
import { AccessDeniedError } from "./access-denied.error.ts";

describe("Access Denied Error", () => {
  describe("constructor", () => {
    it("should instantiate a new Access Denied Error.", () => {
      expect(new AccessDeniedError("Access Denied Error.")).toStrictEqual<Partial<AccessDeniedError>>(
        expect.objectContaining<Partial<AccessDeniedError>>({
          description: "Access Denied Error.",
          error: "access_denied",
          name: "AccessDeniedError",
          status: HttpResponseStatus.Forbidden,
        }),
      );
    });
  });
});
