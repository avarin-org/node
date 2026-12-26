import { Buffer } from "node:buffer";
import { URL } from "node:url";

import { DependencyInjectionContainer } from "@avarin/dependency-injection";
import { createMock } from "@golevelup/ts-vitest";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { HttpResponseStatus } from "../../http/response/http-response-status.enum.ts";
import type { HttpResponse } from "../../http/response/http-response.ts";
import { Logger } from "../../loggers/logger.ts";
import type { DisplayName } from "../display-name.type.ts";
import { PopupDisplay } from "./popup.display.ts";

const body = `
<!DOCTYPE html>
<html>
  <head></head>
  <body onload="openWindow('https://example.com/?var1=string&var2=123&var3=true');">
    <script type="text/javascript">
      function callback(redirectTo) {
        window.location.replace(redirectTo);
      }
      function openWindow(url) {
        const top = Math.floor((window.outerHeight - 640) / 2);
        const left = Math.floor((window.outerWidth - 360) / 2);
        window.open(url, '_blank', \`top=\${top},left=\${left},width=360,height=640\`);
      }
    </script>
  </body>
</html>
`.trim();

describe("Popup Display", () => {
  let display: PopupDisplay;
  const container = new DependencyInjectionContainer();

  const loggerMock = createMock<Logger>();

  beforeEach(() => {
    container.bind(Logger).toValue(loggerMock);
    container.bind(PopupDisplay).toSelf().asSingleton();

    display = container.resolve(PopupDisplay);
  });

  afterEach(() => {
    container.clear();
  });

  describe("name", () => {
    it('should have "popup" as its value.', () => {
      expect(display.name).toBe<DisplayName>("popup");
    });
  });

  describe("createHttpResponse()", () => {
    it("should create an Http Response with a populated Html Body.", () => {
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
          body: Buffer.from(body, "utf8"),
          cookies: {},
          headers: { "content-type": "text/html; charset=UTF-8" },
          status: HttpResponseStatus.OK,
        }),
      );
    });
  });
});
