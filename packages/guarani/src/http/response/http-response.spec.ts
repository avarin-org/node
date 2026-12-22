import { Buffer } from "node:buffer";
import type { OutgoingHttpHeaders } from "node:http";
import { URL } from "node:url";

import { JSON } from "@avarin/primitives/json";
import { beforeEach, describe, expect, it } from "vitest";

import { HttpResponseStatus } from "./http-response-status.enum.ts";
import { HttpResponse } from "./http-response.ts";

const invalidHttpResponseStatus: any[] = [
  undefined,
  null,
  true,
  1.2,
  1n,
  "a",
  Symbol("a"),
  Buffer,
  Buffer.alloc(1),
  () => 1,
  {},
  [],
  -1,
  1,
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
  "",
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
  "",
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
  [""],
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

const invalidHttpResponseCookieNames: any[] = [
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

const invalidHttpResponseCookies: any[] = [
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

const invalidRedirectURLs: any[] = [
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
  "a",
];

const invalidJsonData: any[] = [
  undefined,
  1n,
  Symbol("a"),
  Buffer,
  () => 1,
  { data: undefined },
  { data: 1n },
  { data: Symbol("a") },
  { data: Buffer },
  { data: () => 1 },
  [undefined],
  [1n],
  [Symbol("a")],
  [Buffer],
  [() => 1],
];

const validJsonData: JSON[] = [
  null,
  true,
  1,
  1.2,
  "a",
  [],
  Buffer.alloc(0),
  {},
  [null, true, 1, 1.2, "a", [], Buffer.alloc(0), {}],
  { a: null, b: true, c: 1, d: 1.2, e: "a", f: [], g: Buffer.alloc(0), h: {} },
];

const invalidHtmls: any[] = [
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

describe("Http Response", () => {
  let response: HttpResponse;

  beforeEach(() => {
    response = new HttpResponse();
  });

  describe("setStatus()", () => {
    it.each(invalidHttpResponseStatus)("should throw when the provided Http Response Status is invalid.", (status) => {
      const error = new TypeError("The provided Http Response Status is invalid.");
      expect(() => response.setStatus(status)).toThrow(error);
    });

    it("should set the Status of the Http Response.", () => {
      expect(() => response.setStatus(HttpResponseStatus.Created)).not.toThrow();
      expect(response.status).toBe(HttpResponseStatus.Created);
    });
  });

  describe("setHeader()", () => {
    it.each(invalidHttpResponseHeaderNames)(
      "should throw when the provided Http Response Header Name is invalid.",
      (name) => {
        const error = new TypeError("The provided Http Response Header Name is invalid.");
        expect(() => response.setHeader(name, "header-value")).toThrow(error);
      },
    );

    it.each(invalidHttpResponseHeaderValues)(
      "should throw when the provided Http Response Header Value is invalid.",
      (value) => {
        const error = new TypeError("The provided Http Response Header Value is invalid.");
        expect(() => response.setHeader("header-name", value)).toThrow(error);
      },
    );

    it("should add the provided Header to the Http Response.", () => {
      expect(() => response.setHeader("header-name", "header-value")).not.toThrow();
      expect(response.headers).toStrictEqual<OutgoingHttpHeaders>({ "header-name": "header-value" });
    });
  });

  describe("setHeaders()", () => {
    it.each(invalidHttpResponseHeaders)(
      "should throw when the provided Http Response Headers is invalid.",
      (headers) => {
        const error = new TypeError("The provided Http Response Headers is invalid.");
        expect(() => response.setHeaders(headers)).toThrow(error);
      },
    );

    it("should add the provided Headers to the Http Response.", () => {
      expect(() => response.setHeaders({ "header-name": "header-value" })).not.toThrow();
      expect(response.headers).toStrictEqual<OutgoingHttpHeaders>({ "header-name": "header-value" });
    });
  });

  describe("setCookie()", () => {
    it.each(invalidHttpResponseCookieNames)(
      "should throw when the provided Http Response Cookie Name is invalid.",
      (name) => {
        const error = new TypeError("The provided Http Response Cookie Name is invalid.");
        expect(() => response.setCookie(name, "cookie-value")).toThrow(error);
      },
    );

    it("should add the provided Cookie to the Http Response.", () => {
      expect(() => response.setCookie("cookie-name", "cookie-value")).not.toThrow();
      expect(response.cookies).toStrictEqual<NodeJS.Dict<unknown>>({ "cookie-name": "cookie-value" });
    });
  });

  describe("setCookies()", () => {
    it.each(invalidHttpResponseCookies)(
      "should throw when the provided Http Response Cookies is invalid.",
      (cookies) => {
        const error = new TypeError("The provided Http Response Cookies is invalid.");
        expect(() => response.setCookies(cookies)).toThrow(error);
      },
    );

    it("should add the provided Cookies to the Http Response.", () => {
      expect(() => response.setCookies({ "cookie-name": "cookie-value" })).not.toThrow();
      expect(response.cookies).toStrictEqual<NodeJS.Dict<unknown>>({ "cookie-name": "cookie-value" });
    });
  });

  describe("redirect()", () => {
    it.each(invalidRedirectURLs)("should throw when the provided Redirect URL is invalid.", (url) => {
      const error = new TypeError("The provided Redirect URL is invalid.");
      expect(() => response.redirect(url)).toThrow(error);
    });

    it("should set the provided Redirect URL string as the Redirect Http Response.", () => {
      const url = "https://client.example.com/oidc/callback";

      expect(() => response.redirect(url)).not.toThrow();

      expect(response.status).toBe(HttpResponseStatus.SeeOther);
      expect(response.headers).toStrictEqual<OutgoingHttpHeaders>({ location: url });
    });

    it("should set the provided Redirect URL as the Redirect Http Response.", () => {
      const url = new URL("https://client.example.com/oidc/callback");

      expect(() => response.redirect(url)).not.toThrow();

      expect(response.status).toBe(HttpResponseStatus.SeeOther);
      expect(response.headers).toStrictEqual<OutgoingHttpHeaders>({ location: url.href });
    });
  });

  describe("json()", () => {
    it.each(invalidJsonData)("should throw when the provided JSON Data is invalid.", (data) => {
      const error = new TypeError("The provided JSON Data is invalid.");
      expect(() => response.json(data)).toThrow(error);
    });

    it.each(validJsonData)("should set the provided JSON Data as the Body of the Http Response.", (data) => {
      expect(() => response.json(data)).not.toThrow();

      expect(response.headers).toStrictEqual<OutgoingHttpHeaders>({ "content-type": "application/json" });
      expect(response.body).toStrictEqual(Buffer.from(JSON.stringify(data), "utf8"));
    });
  });

  describe("html()", () => {
    it.each(invalidHtmls)("should throw when the provided Html is invalid.", (html) => {
      const error = new TypeError("The provided Html is invalid.");
      expect(() => response.html(html)).toThrow(error);
    });

    it("should set the provided Html as the Body of the Http Response.", () => {
      const html = "<html></html>";

      expect(() => response.html(html)).not.toThrow();

      expect(response.headers).toStrictEqual<OutgoingHttpHeaders>({ "content-type": "text/html; charset=UTF-8" });
      expect(response.body).toStrictEqual(Buffer.from(html, "utf8"));
    });
  });
});
