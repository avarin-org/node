import { describe, expect, it } from "vitest";

import { HttpResponseStatus } from "../../http/response/http-response-status.enum.ts";
import { InvalidScopeError } from "./invalid-scope.error.ts";

describe("Invalid Scope Error", () => {
  describe("constructor", () => {
    it("should instantiate a new Invalid Scope Error.", () => {
      expect(new InvalidScopeError("Invalid Scope Error.")).toStrictEqual<Partial<InvalidScopeError>>(
        expect.objectContaining<Partial<InvalidScopeError>>({
          description: "Invalid Scope Error.",
          error: "invalid_scope",
          name: "InvalidScopeError",
          status: HttpResponseStatus.BadRequest,
        }),
      );
    });
  });
});
