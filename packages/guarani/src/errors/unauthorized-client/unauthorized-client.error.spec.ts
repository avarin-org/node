import { describe, expect, it } from "vitest";

import { HttpResponseStatus } from "../../http/response/http-response-status.enum.ts";
import { UnauthorizedClientError } from "./unauthorized-client.error.ts";

describe("Unauthorized Client Error", () => {
  describe("constructor", () => {
    it("should instantiate a new Unauthorized Client Error.", () => {
      expect(new UnauthorizedClientError("Unauthorized Client Error.")).toStrictEqual<Partial<UnauthorizedClientError>>(
        expect.objectContaining<Partial<UnauthorizedClientError>>({
          description: "Unauthorized Client Error.",
          error: "unauthorized_client",
          name: "UnauthorizedClientError",
          status: HttpResponseStatus.Forbidden,
        }),
      );
    });
  });
});
