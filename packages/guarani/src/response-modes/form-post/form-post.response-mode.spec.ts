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
import { FormPostResponseMode } from "./form-post.response-mode.ts";

const body = `
<!DOCTYPE html>
<html>
<head>
  <title>Authorizing...</title>
</head>
<body onload="document.forms[0].submit();">
  <form method="POST" action="https:&#x2F;&#x2F;client.example.com&#x2F;oidc&#x2F;callback">
    <input type="hidden" name="state" value="client_state" />
    <input type="hidden" name="var1" value="string" />
    <input type="hidden" name="var2" value="123" />
    <input type="hidden" name="var3" value="true" />
    <noscript>
      <p>Your browser does not support javascript or it is disabled.</p>
      <button autofocus type="submit">Continue</button>
    </noscript>
  </form>
</body>
</html>
`.trim();

describe("Form Post Response Mode", () => {
  let responseMode: FormPostResponseMode;
  const container = new DependencyInjectionContainer();

  const loggerMock = createMock<Logger>();

  beforeEach(() => {
    container.bind(Logger).toValue(loggerMock);
    container.bind(FormPostResponseMode).toSelf().asSingleton();

    responseMode = container.resolve(FormPostResponseMode);
  });

  afterEach(() => {
    container.clear();
  });

  describe("name", () => {
    it('should have "form_post" as its value.', () => {
      expect(responseMode.name).toBe<ResponseModeName>("form_post");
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
          body: Buffer.from(body, "utf8"),
          cookies: {},
          headers: { "content-type": "text/html; charset=UTF-8" },
          status: HttpResponseStatus.OK,
        }),
      );
    });
  });
});
