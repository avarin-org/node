import { describe, expect, it } from "vitest";

import { HttpResponseStatus } from "../../http/response/http-response-status.enum.ts";
import { UnsupportedResponseTypeError } from "./unsupported-response-type.error.ts";

describe("Unsupported Response Type Error", () => {
  describe("constructor", () => {
    it("should instantiate a new Unsupported Response Type Error.", () => {
      expect(new UnsupportedResponseTypeError("Unsupported Response Type Error.")).toStrictEqual<Partial<UnsupportedResponseTypeError>>(
        expect.objectContaining<Partial<UnsupportedResponseTypeError>>({
          description: "Unsupported Response Type Error.",
          error: "unsupported_response_type",
          name: "UnsupportedResponseTypeError",
          status: HttpResponseStatus.BadRequest,
        }),
      );
    });
  });
});
