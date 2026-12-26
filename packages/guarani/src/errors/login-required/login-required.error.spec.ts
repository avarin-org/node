import { describe, expect, it } from "vitest";

import { HttpResponseStatus } from "../../http/response/http-response-status.enum.ts";
import { LoginRequiredError } from "./login-required.error.ts";

describe("Login Required Error", () => {
  describe("constructor", () => {
    it("should instantiate a new Login Required Error.", () => {
      expect(new LoginRequiredError("Login Required Error.")).toStrictEqual<Partial<LoginRequiredError>>(
        expect.objectContaining<Partial<LoginRequiredError>>({
          description: "Login Required Error.",
          error: "login_required",
          name: "LoginRequiredError",
          status: HttpResponseStatus.Unauthorized,
        }),
      );
    });
  });
});
