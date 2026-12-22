import { Buffer } from "node:buffer";

import { DependencyInjectionContainer } from "@avarin/dependency-injection";
import { JSON } from "@avarin/primitives/json";
import { createMock } from "@golevelup/ts-vitest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { Endpoint } from "../endpoints/endpoint.ts";
import { MethodNotAllowedError } from "../errors/method-not-allowed/method-not-allowed.error.ts";
import { NotFoundError } from "../errors/not-found/not-found.error.ts";
import { Logger } from "../loggers/logger.ts";
import { IdentityProvider } from "./identity-provider.ts";
import { HttpRequestMethod } from "./request/http-request-method.enum.ts";
import type { HttpRequest } from "./request/http-request.ts";
import { HttpResponseStatus } from "./response/http-response-status.enum.ts";
import { HttpResponse } from "./response/http-response.ts";

describe("Identity Provider", () => {
  let provider: IdentityProvider;
  const container = new DependencyInjectionContainer();

  const loggerMock = createMock<Logger>();

  const endpointMock = createMock<Endpoint>({
    name: "custom",
    path: "/oidc/custom",
    routes: [{ handler: vi.fn(), method: HttpRequestMethod.POST }],
  });

  beforeEach(() => {
    container.bind(Logger).toValue(loggerMock);
    container.bind(Endpoint).toValue(endpointMock);
    container.bind(IdentityProvider).toSelf().asSingleton();

    provider = container.resolve(IdentityProvider);
  });

  afterEach(() => {
    container.clear();
    vi.resetAllMocks();
  });

  describe("handle()", () => {
    it("should return an Error Response when the requested Endpoint is not found.", async () => {
      const request = createMock<HttpRequest>({ method: HttpRequestMethod.POST, path: "/oidc/unknown" });

      const error = new NotFoundError('Endpoint "/oidc/unknown" not found.');

      await expect(provider.handle(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.from(JSON.stringify(error.toJSON() as JSON), "utf8"),
          cookies: {},
          headers: { ...error.headers, "content-type": "application/json" },
          status: error.status,
        }),
      );

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        '[IdentityProvider] Endpoint "/oidc/unknown" not found',
        "786373a1-ecd1-4dd8-912b-865d4d262d60",
        { request },
        error,
      );
    });

    it("should return an Error Response when the requested Endpoint does not support the provided Http Request Method.", async () => {
      const request = createMock<HttpRequest>({ method: HttpRequestMethod.DELETE, path: "/oidc/custom" });

      const error = new MethodNotAllowedError(
        'The Endpoint "/oidc/custom" does not support the Http Request Method "DELETE".',
      );

      await expect(provider.handle(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.from(JSON.stringify(error.toJSON() as JSON), "utf8"),
          cookies: {},
          headers: { ...error.headers, "content-type": "application/json" },
          status: error.status,
        }),
      );

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        '[IdentityProvider] The Endpoint "/oidc/custom" does not support the Http Request Method "DELETE"',
        "8d47604a-a586-4b71-9ce6-c13cf7dda9df",
        { request },
        error,
      );
    });

    it("should return the Http Response of the requested Endpoint.", async () => {
      const request = createMock<HttpRequest>({ method: HttpRequestMethod.POST, path: "/oidc/custom" });

      endpointMock.routes[0]!.handler.mockResolvedValueOnce(
        new HttpResponse()
          .setCookies({ "cookie-name": "cookie-value" })
          .setHeaders({ "cache-control": "no-store", pragma: "no-cache" })
          .setStatus(HttpResponseStatus.Created)
          .json({ message: "Custom Endpoint Response." }),
      );

      await expect(provider.handle(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.from(JSON.stringify({ message: "Custom Endpoint Response." }), "utf8"),
          cookies: { "cookie-name": "cookie-value" },
          headers: { "cache-control": "no-store", "content-type": "application/json", pragma: "no-cache" },
          status: HttpResponseStatus.Created,
        }),
      );
    });
  });
});
