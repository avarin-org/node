import { Buffer } from "node:buffer";
import type { OutgoingHttpHeaders } from "node:http";

import { beforeEach, describe, expect, it } from "vitest";

import { HttpResponseStatus } from "../http/response/http-response-status.enum.ts";
import type { ErrorResponse } from "../responses/error/error-response.ts";
import { IdentityProviderError } from "./identity-provider.error.ts";

const invalidErrorCodes: any[] = [
  undefined,
  null,
  true,
  1,
  1.2,
  1n,
  Symbol("a"),
  Buffer,
  Buffer.alloc(1),
  () => 1,
  {},
  [],
];

const invalidErrorDescriptions: any[] = [
  undefined,
  null,
  true,
  1,
  1.2,
  1n,
  Symbol("a"),
  Buffer,
  Buffer.alloc(1),
  () => 1,
  {},
  [],
];

const invalidErrorOptions: any[] = [null, true, 1, 1.2, 1n, "a", Symbol("a"), Buffer, Buffer.alloc(1), () => 1, []];

const invalidErrorOptionFatals: any[] = [
  undefined,
  null,
  1,
  1.2,
  1n,
  "a",
  Symbol("a"),
  Buffer,
  Buffer.alloc(1),
  () => 1,
  {},
  [],
];

const invalidHttpResponseHeaderNames: any[] = [
  undefined,
  null,
  true,
  1,
  1.2,
  1n,
  Symbol("a"),
  Buffer,
  Buffer.alloc(1),
  () => 1,
  {},
  [],
];

const invalidHttpResponseHeaderValues: any[] = [
  undefined,
  null,
  true,
  1n,
  Symbol("a"),
  Buffer,
  Buffer.alloc(1),
  () => 1,
  {},
  [],
  [undefined],
  [null],
  [true],
  [1],
  [1.2],
  [1n],
  [Symbol("a")],
  [Buffer],
  [Buffer.alloc(1)],
  [() => 1],
  [{}],
  [[]],
];

const invalidHttpResponseHeaders: any[] = [
  undefined,
  null,
  true,
  1,
  1.2,
  1n,
  "a",
  Symbol("a"),
  Buffer,
  Buffer.alloc(1),
  () => 1,
  [],
];

describe("Identity Provider Error", () => {
  describe("constructor", () => {
    it.each(invalidErrorCodes)("should throw when the provided Error Code is invalid.", (errorCode) => {
      const error = new TypeError("The provided Error Code is invalid.");
      expect(() => new IdentityProviderError(errorCode, "Identity Provider Error.")).toThrow(error);
    });

    it.each(invalidErrorDescriptions)("should throw when the provided Error Description is invalid.", (description) => {
      const error = new TypeError("The provided Error Description is invalid.");
      expect(() => new IdentityProviderError("identity_provider_error", description)).toThrow(error);
    });

    it.each(invalidErrorOptions)("should throw when the provided Error Options is invalid.", (options) => {
      const error = new TypeError("The provided Error Options is invalid.");

      expect(() => new IdentityProviderError("identity_provider_error", "Identity Provider Error.", options)).toThrow(
        error,
      );
    });

    it.each(invalidErrorOptionFatals)("should throw when the provided Error Option Fatal is invalid.", (fatal) => {
      const error = new TypeError("The provided Error Option Fatal is invalid.");

      expect(() => new IdentityProviderError("identity_provider_error", "Identity Provider Error.", { fatal })).toThrow(
        error,
      );
    });

    it("should instantiate an Identity Provider Error.", () => {
      expect(new IdentityProviderError("identity_provider_error", "Identity Provider Error.")).toStrictEqual<
        Partial<IdentityProviderError>
      >(
        expect.objectContaining<Partial<IdentityProviderError>>({
          description: "Identity Provider Error.",
          error: "identity_provider_error",
          fatal: false,
          headers: {},
          message: "Identity Provider Error.",
          name: "IdentityProviderError",
          status: HttpResponseStatus.BadRequest,
        }),
      );
    });

    it("should instantiate an Identity Provider Error with Error Options.", () => {
      const cause = new Error("Cause Error.");

      expect(
        new IdentityProviderError("identity_provider_error", "Identity Provider Error.", { cause, fatal: true }),
      ).toStrictEqual<Partial<IdentityProviderError>>(
        expect.objectContaining<Partial<IdentityProviderError>>({
          cause,
          description: "Identity Provider Error.",
          error: "identity_provider_error",
          fatal: true,
          headers: {},
          message: "Identity Provider Error.",
          name: "IdentityProviderError",
          status: HttpResponseStatus.BadRequest,
        }),
      );
    });
  });

  describe("setHttpHeader()", () => {
    let identityProviderError: IdentityProviderError;

    beforeEach(() => {
      identityProviderError = new IdentityProviderError("identity_provider_error", "Identity Provider Error.");
    });

    it.each(invalidHttpResponseHeaderNames)("should throw when the provided Http Header Name is invalid.", (name) => {
      const error = new TypeError("The provided Http Header Name is invalid.");
      expect(() => identityProviderError.setHttpHeader(name, "header-value")).toThrow(error);
    });

    it.each(invalidHttpResponseHeaderValues)(
      "should throw when the provided Http Header Value is invalid.",
      (value) => {
        const error = new TypeError("The provided Http Header Value is invalid.");
        expect(() => identityProviderError.setHttpHeader("header-name", value)).toThrow(error);
      },
    );

    it("should add the provided Http Header to the Identity Provider Error.", () => {
      expect(() => identityProviderError.setHttpHeader("header-name", "header-value")).not.toThrow();
      expect(identityProviderError.headers).toStrictEqual<OutgoingHttpHeaders>({ "header-name": "header-value" });
    });
  });

  describe("setHttpHeaders()", () => {
    let identityProviderError: IdentityProviderError;

    beforeEach(() => {
      identityProviderError = new IdentityProviderError("identity_provider_error", "Identity Provider Error.");
    });

    it.each(invalidHttpResponseHeaders)("should throw when the provided Http Headers is invalid.", (headers) => {
      const error = new TypeError("The provided Http Headers is invalid.");
      expect(() => identityProviderError.setHttpHeaders(headers)).toThrow(error);
    });

    it("should add the provided Http Headers to the Identity Provider Error.", () => {
      expect(() => identityProviderError.setHttpHeaders({ "header-name": "header-value" })).not.toThrow();
      expect(identityProviderError.headers).toStrictEqual<OutgoingHttpHeaders>({ "header-name": "header-value" });
    });
  });

  describe("toJSON()", () => {
    it("should return an Error Response.", () => {
      const identityProviderError = new IdentityProviderError("identity_provider_error", "Identity Provider Error.");

      expect(identityProviderError.toJSON()).toStrictEqual<ErrorResponse>({
        error: "identity_provider_error",
        error_description: "Identity Provider Error.",
      });
    });
  });
});
