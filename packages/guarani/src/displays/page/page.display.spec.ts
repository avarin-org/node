import { Buffer } from "node:buffer";
import { URL } from "node:url";

import { DependencyInjectionContainer } from "@avarin/dependency-injection";
import { createMock } from "@golevelup/ts-vitest";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { HttpResponseStatus } from "../../http/response/http-response-status.enum.ts";
import type { HttpResponse } from "../../http/response/http-response.ts";
import { Logger } from "../../loggers/logger.ts";
import type { DisplayName } from "../display-name.type.ts";
import { PageDisplay } from "./page.display.ts";

describe("Page Display", () => {
  let display: PageDisplay;
  const container = new DependencyInjectionContainer();

  const loggerMock = createMock<Logger>();

  beforeEach(() => {
    container.bind(Logger).toValue(loggerMock);
    container.bind(PageDisplay).toSelf().asSingleton();

    display = container.resolve(PageDisplay);
  });

  afterEach(() => {
    container.clear();
  });

  describe("name", () => {
    it('should have "page" as its value.', () => {
      expect(display.name).toBe<DisplayName>("page");
    });
  });

  describe("createHttpResponse()", () => {
    it("should create a Redirect Http Response with a populated URL Query.", () => {
      expect(
        display.createHttpResponse(new URL("https://example.com"), {
          var1: "string",
          var2: 123,
          var3: true,
          var4: null,
          var5: undefined,
        }),
      ).toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: { location: "https://example.com/?var1=string&var2=123&var3=true" },
          status: HttpResponseStatus.SeeOther,
        }),
      );
    });

    it("should create a Redirect Http Response with a populated URL Query preserving the previous Parameters.", () => {
      expect(
        display.createHttpResponse(new URL("https://example.com/?tenant=tenant_id"), {
          var1: "string",
          var2: 123,
          var3: true,
          var4: null,
          var5: undefined,
        }),
      ).toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: { location: "https://example.com/?tenant=tenant_id&var1=string&var2=123&var3=true" },
          status: HttpResponseStatus.SeeOther,
        }),
      );
    });
  });
});
