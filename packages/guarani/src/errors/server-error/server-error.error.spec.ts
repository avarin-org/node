import { describe, expect, it } from "vitest";

import { HttpResponseStatus } from "../../http/response/http-response-status.enum.ts";
import { ServerErrorError } from "./server-error.error.ts";

describe("Server Error Error", () => {
  describe("constructor", () => {
    it("should instantiate a new Server Error Error.", () => {
      expect(new ServerErrorError("Server Error Error.")).toStrictEqual<Partial<ServerErrorError>>(
        expect.objectContaining<Partial<ServerErrorError>>({
          description: "Server Error Error.",
          error: "server_error",
          name: "ServerErrorError",
          status: HttpResponseStatus.InternalServerError,
        }),
      );
    });
  });
});
