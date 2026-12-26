import { describe, expect, it } from "vitest";

import { HttpResponseStatus } from "../../http/response/http-response-status.enum.ts";
import { AccountSelectionRequiredError } from "./account-selection-required.error.ts";

describe("Account Selection Required Error", () => {
  describe("constructor", () => {
    it("should instantiate a new Account Selection Required Error.", () => {
      expect(new AccountSelectionRequiredError("Account Selection Required Error.")).toStrictEqual<
        Partial<AccountSelectionRequiredError>
      >(
        expect.objectContaining<Partial<AccountSelectionRequiredError>>({
          description: "Account Selection Required Error.",
          error: "account_selection_required",
          name: "AccountSelectionRequiredError",
          status: HttpResponseStatus.Unauthorized,
        }),
      );
    });
  });
});
