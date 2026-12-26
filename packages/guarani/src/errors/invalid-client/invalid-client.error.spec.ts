import { describe, expect, it } from "vitest";

import { HttpResponseStatus } from "../../http/response/http-response-status.enum.ts";
import { InvalidClientError } from "./invalid-client.error.ts";

describe("Invalid Client Error", () => {
  describe("constructor", () => {
    it("should instantiate a new Invalid Client Error.", () => {
      expect(new InvalidClientError("Invalid Client Error.")).toStrictEqual<Partial<InvalidClientError>>(
        expect.objectContaining<Partial<InvalidClientError>>({
          description: "Invalid Client Error.",
          error: "invalid_client",
          name: "InvalidClientError",
          status: HttpResponseStatus.Unauthorized,
        }),
      );
    });
  });
});
