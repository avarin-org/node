import { describe, expect, it } from "vitest";

import { HttpResponseStatus } from "../../http/response/http-response-status.enum.ts";
import { InvalidRequestError } from "./invalid-request.error.ts";

describe("Invalid Request Error", () => {
  describe("constructor", () => {
    it("should instantiate a new Invalid Request Error.", () => {
      expect(new InvalidRequestError("Invalid Request Error.")).toStrictEqual<Partial<InvalidRequestError>>(
        expect.objectContaining<Partial<InvalidRequestError>>({
          description: "Invalid Request Error.",
          error: "invalid_request",
          name: "InvalidRequestError",
          status: HttpResponseStatus.BadRequest,
        }),
      );
    });
  });
});
