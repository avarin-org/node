import { Buffer } from "node:buffer";
import qs from "node:querystring";
import type { ParsedUrlQuery } from "node:querystring";
import { URL } from "node:url";

import { Enum } from "@avarin/primitives/enum";
import { JSON } from "@avarin/primitives/json";
import { describe, expect, it } from "vitest";

import { InvalidRequestError } from "../../errors/invalid-request/invalid-request.error.ts";
import { UnsupportedMediaTypeError } from "../../errors/unsupported-media-type/unsupported-media-type.error.ts";
import { HttpRequestMethod } from "./http-request-method.enum.ts";
import type { HttpRequestParameters } from "./http-request.parameters.ts";
import { HttpRequest } from "./http-request.ts";

const invalidHttpRequestParameters: any[] = [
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

const invalidHttpRequestMethods: any[] = [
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
  "",
];

const invalidHttpRequestUrls: any[] = [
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
  {},
  [],
];

const invalidHttpRequestHeaders: any[] = [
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
  { "header-name": undefined },
  { "header-name": null },
  { "header-name": true },
  { "header-name": 1 },
  { "header-name": 1.2 },
  { "header-name": 1n },
  { "header-name": Symbol("a") },
  { "header-name": Buffer },
  { "header-name": Buffer.alloc(1) },
  { "header-name": () => 1 },
  { "header-name": {} },
  { "header-name": "" },
  { "header-name": [] },
  { "header-name": [undefined] },
  { "header-name": [null] },
  { "header-name": [true] },
  { "header-name": [1] },
  { "header-name": [1.2] },
  { "header-name": [1n] },
  { "header-name": [Symbol("a")] },
  { "header-name": [Buffer] },
  { "header-name": [Buffer.alloc(1)] },
  { "header-name": [() => 1] },
  { "header-name": [[]] },
  { "header-name": [{}] },
  { "header-name": [""] },
];

const invalidHttpRequestCookies: any[] = [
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

const invalidHttpRequestBodies: any[] = [
  undefined,
  null,
  true,
  1,
  1.2,
  1n,
  "a",
  Symbol("a"),
  URL,
  new URL("https://provider.example.com/path"),
  () => 1,
  {},
  [],
];

describe("Http Request", () => {
  describe("constructor", () => {
    const parametersFactory = (parameters: Partial<HttpRequestParameters> = {}): HttpRequestParameters => ({
      body: Buffer.alloc(0),
      cookies: {},
      headers: {},
      method: HttpRequestMethod.GET,
      url: new URL("https://provider.example.com/path"),
      ...parameters,
    });

    it.each(invalidHttpRequestParameters)(
      "should throw when the provided Http Request Parameters is invalid.",
      (parameters) => {
        const error = new TypeError("The provided Http Request Parameters is invalid.");
        expect(() => new HttpRequest(parameters)).toThrow(error);
      },
    );

    it.each(invalidHttpRequestMethods)("should throw when the provided Http Request Method is invalid.", (method) => {
      const parameters = parametersFactory({ method });
      const error = new TypeError("Invalid Http Request Method.");

      expect(() => new HttpRequest(parameters)).toThrow(error);
    });

    it("should throw when the provided Http Request Method is unsupported.", () => {
      const parameters = parametersFactory({ method: "UNKNOWN" as HttpRequestMethod });
      const error = new TypeError('Unsupported Http Request Method "UNKNOWN".');

      expect(() => new HttpRequest(parameters)).toThrow(error);
    });

    it.each(invalidHttpRequestUrls)("should throw when the provided Http Request URL is invalid.", (url) => {
      const parameters = parametersFactory({ url });
      const error = new TypeError("Invalid Http Request URL.");

      expect(() => new HttpRequest(parameters)).toThrow(error);
    });

    it.each(invalidHttpRequestHeaders)("should throw when the provided Http Request Headers is invalid.", (headers) => {
      const parameters = parametersFactory({ headers });
      const error = new TypeError("Invalid Http Request Headers.");

      expect(() => new HttpRequest(parameters)).toThrow(error);
    });

    it.each(invalidHttpRequestCookies)("should throw when the provided Http Request Cookies is invalid.", (cookies) => {
      const parameters = parametersFactory({ cookies });
      const error = new TypeError("Invalid Http Request Cookies.");

      expect(() => new HttpRequest(parameters)).toThrow(error);
    });

    it.each(invalidHttpRequestBodies)("should throw when the provided Http Request Body is invalid.", (body) => {
      const parameters = parametersFactory({ body });
      const error = new TypeError("Invalid Http Request Body.");

      expect(() => new HttpRequest(parameters)).toThrow(error);
    });

    it.each(Enum.getValues(HttpRequestMethod))("should instantiate an Http Request.", (method) => {
      expect(
        new HttpRequest({
          body: Buffer.alloc(0),
          cookies: { "cookie-name": "cookie-value" },
          headers: { "header-name": "header-value" },
          method,
          url: new URL("https://provider.example.com/path?foo=bar"),
        }),
      ).toStrictEqual<Partial<HttpRequest>>(
        expect.objectContaining<Partial<HttpRequest>>({
          cookies: { "cookie-name": "cookie-value" },
          headers: { "header-name": "header-value" },
          method,
          path: "/path",
          query: expect.objectContaining({ foo: "bar" }),
        }),
      );
    });
  });

  describe("form()", () => {
    it('should throw when the provided Content-Type does not match the expected value of "application/x-www-form-urlencoded".', () => {
      const request = new HttpRequest({
        body: Buffer.from(JSON.stringify({ message: "Lorem ipsum." }), "utf8"),
        cookies: {},
        headers: { "content-type": "application/json" },
        method: HttpRequestMethod.POST,
        url: new URL("https://provider.example.com/path"),
      });

      const error = new UnsupportedMediaTypeError('Unexpected Content-Type "application/json".', { fatal: true });

      expect(() => request.form()).toThrow(error);
    });

    it("should return the Http Request Body.", () => {
      const request = new HttpRequest({
        body: Buffer.from(qs.stringify({ message: "Lorem ipsum." }), "utf8"),
        cookies: {},
        headers: { "content-type": "application/x-www-form-urlencoded" },
        method: HttpRequestMethod.POST,
        url: new URL("https://provider.example.com/path"),
      });

      expect(request.form()).toStrictEqual<ParsedUrlQuery>(expect.objectContaining({ message: "Lorem ipsum." }));
    });
  });

  describe("json()", () => {
    it('should throw when the provided Content-Type does not match the expected value of "application/json".', () => {
      const request = new HttpRequest({
        body: Buffer.from(qs.stringify({ message: "Lorem ipsum." }), "utf8"),
        cookies: {},
        headers: { "content-type": "application/x-www-form-urlencoded" },
        method: HttpRequestMethod.POST,
        url: new URL("https://provider.example.com/path"),
      });

      const error = new UnsupportedMediaTypeError('Unexpected Content-Type "application/x-www-form-urlencoded".', {
        fatal: true,
      });

      expect(() => request.json()).toThrow(error);
    });

    it("should throw when the Http Request Body is invalid.", () => {
      const request = new HttpRequest({
        body: Buffer.from("{", "utf8"),
        cookies: {},
        headers: { "content-type": "application/json" },
        method: HttpRequestMethod.POST,
        url: new URL("https://provider.example.com/path"),
      });

      const error = new InvalidRequestError("The provided Http Request Body is invalid.", { fatal: true });

      expect(() => request.json()).toThrow(error);
    });

    it("should return the Http Request Body.", () => {
      const request = new HttpRequest({
        body: Buffer.from(JSON.stringify({ message: "Lorem ipsum." }), "utf8"),
        cookies: {},
        headers: { "content-type": "application/json" },
        method: HttpRequestMethod.POST,
        url: new URL("https://provider.example.com/path"),
      });

      expect(request.json()).toStrictEqual<NodeJS.Dict<JSON>>({ message: "Lorem ipsum." });
    });
  });
});
