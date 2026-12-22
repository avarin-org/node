import { describe, expect, it } from "vitest";

import { HttpResponseStatus } from "../../http/response/http-response-status.enum.ts";
import { UnsupportedMediaTypeError } from "./unsupported-media-type.error.ts";

describe("Unsupported Media Type", () => {
  describe("constructor", () => {
    it("should instantiate a new Unsupported Media Type.", () => {
      expect(new UnsupportedMediaTypeError("Unsupported Media Type.")).toStrictEqual<
        Partial<UnsupportedMediaTypeError>
      >(
        expect.objectContaining<Partial<UnsupportedMediaTypeError>>({
          description: "Unsupported Media Type.",
          error: "unsupported_media_type",
          name: "UnsupportedMediaTypeError",
          status: HttpResponseStatus.UnsupportedMediaType,
        }),
      );
    });
  });
});
