import { describe, expect, it } from "vitest";

import { HttpResponseStatus } from "../../http/response/http-response-status.enum.ts";
import { NotFoundError } from "./not-found.error.ts";

describe("Not Found Error", () => {
  describe("constructor", () => {
    it("should instantiate a new Not Found Error.", () => {
      expect(new NotFoundError("Not Found Error.")).toStrictEqual<Partial<NotFoundError>>(
        expect.objectContaining<Partial<NotFoundError>>({
          description: "Not Found Error.",
          error: "not_found",
          name: "NotFoundError",
          status: HttpResponseStatus.NotFound,
        }),
      );
    });
  });
});
