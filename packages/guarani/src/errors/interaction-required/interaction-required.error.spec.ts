import { describe, expect, it } from "vitest";

import { HttpResponseStatus } from "../../http/response/http-response-status.enum.ts";
import { InteractionRequiredError } from "./interaction-required.error.ts";

describe("Interaction Required Error", () => {
  describe("constructor", () => {
    it("should instantiate a new Interaction Required Error.", () => {
      expect(new InteractionRequiredError("Interaction Required Error.")).toStrictEqual<
        Partial<InteractionRequiredError>
      >(
        expect.objectContaining<Partial<InteractionRequiredError>>({
          description: "Interaction Required Error.",
          error: "interaction_required",
          name: "InteractionRequiredError",
          status: HttpResponseStatus.Unauthorized,
        }),
      );
    });
  });
});
