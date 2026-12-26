import { Buffer } from "node:buffer";
import { URL } from "node:url";

import { DependencyInjectionContainer } from "@avarin/dependency-injection";
import { createMock } from "@golevelup/ts-vitest";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import type { AuthorizationContext } from "../../contexts/authorization/authorization-context.ts";
import { HttpResponseStatus } from "../../http/response/http-response-status.enum.ts";
import type { HttpResponse } from "../../http/response/http-response.ts";
import { Logger } from "../../loggers/logger.ts";
import type { AuthorizationResponse } from "../../responses/authorization/authorization-response.ts";
import type { ResponseModeName } from "../response-mode-name.type.ts";
import { FragmentResponseMode } from "./fragment.response-mode.ts";

describe("Fragment Response Mode", () => {
  let responseMode: FragmentResponseMode;
  const container = new DependencyInjectionContainer();

  const loggerMock = createMock<Logger>();

  beforeEach(() => {
    container.bind(Logger).toValue(loggerMock);
    container.bind(FragmentResponseMode).toSelf().asSingleton();

    responseMode = container.resolve(FragmentResponseMode);
  });

  afterEach(() => {
    container.clear();
  });

  describe("name", () => {
    it('should have "fragment" as its value.', () => {
      expect(responseMode.name).toBe<ResponseModeName>("fragment");
    });
  });

  describe("createHttpResponse()", () => {
    let parameters: AuthorizationResponse;

    beforeEach(() => {
      parameters = createMock<AuthorizationResponse>({
        state: "client_state",
        var1: "string",
        var2: 123,
        var3: true,
        var4: null,
        var5: undefined,
      });
    });

    it("should create a Redirect Http Response with a populated URL Fragment.", async () => {
      const context = createMock<AuthorizationContext>({
        redirectUri: new URL("https://client.example.com/oidc/callback"),
      });

      await expect(responseMode.createHttpResponse(context, parameters)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: {
            location: "https://client.example.com/oidc/callback#state=client_state&var1=string&var2=123&var3=true",
          },
          status: HttpResponseStatus.SeeOther,
        }),
      );
    });

    it("should create a Redirect Http Response with a populated URL Fragment while preserving the previous Parameters.", async () => {
      const context = createMock<AuthorizationContext>({
        redirectUri: new URL("https://client.example.com/oidc/callback#tenant=tenant_id"),
      });

      await expect(responseMode.createHttpResponse(context, parameters)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: {
            location:
              "https://client.example.com/oidc/callback#tenant=tenant_id&state=client_state&var1=string&var2=123&var3=true",
          },
          status: HttpResponseStatus.SeeOther,
        }),
      );
    });
  });
});
