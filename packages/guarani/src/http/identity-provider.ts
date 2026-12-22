import { Inject, InjectAll, Injectable } from "@avarin/dependency-injection";

import { Endpoint } from "../endpoints/endpoint.ts";
import { MethodNotAllowedError } from "../errors/method-not-allowed/method-not-allowed.error.ts";
import { NotFoundError } from "../errors/not-found/not-found.error.ts";
import { Logger } from "../loggers/logger.ts";
import { asIdentityProviderError } from "../utils/as-identity-provider-error/as-identity-provider-error.ts";
import type { HttpRequest } from "./request/http-request.ts";
import { HttpResponse } from "./response/http-response.ts";

/**
 * Implementation of the Identity Provider.
 *
 * Provides an abstraction of a Web Server that allows the Application to directly interface with the Identity
 * Provider's Endpoints via the method **handle()** when used as is.
 *
 * It is also possible to extend the functionality of the Identity Provider by subclassing it and using the injected
 * **Endpoints** directly without proxing it via handle(), and instead accessing the Endpoints' Handlers to route them
 * in the Web Server.
 */
@Injectable()
export class IdentityProvider {
  /**
   * Instantiates a new Identity Provider.
   *
   * @param logger Logger of the Identity Provider.
   * @param endpoints Endpoints of the Identity Provider.
   */
  public constructor(
    @Inject(Logger) protected readonly logger: Logger,
    @InjectAll(Endpoint) protected readonly endpoints: Endpoint[],
  ) {}

  /**
   * Creates an Http Response for the requested Identity Provider Endpoint.
   *
   * @param request Http Request.
   * @returns Http Response.
   */
  public async handle(request: HttpRequest): Promise<HttpResponse> {
    this.logger.debug(`[${this.constructor.name}] Called handle()`, "05956a82-c04f-4b88-92b6-ca49c81b1277", {
      request,
    });

    try {
      const endpoint = this.endpoints.find((registeredEndpoint) => registeredEndpoint.path === request.path);

      if (typeof endpoint === "undefined") {
        const error = new NotFoundError(`Endpoint "${request.path}" not found.`);

        this.logger.error(
          `[${this.constructor.name}] Endpoint "${request.path}" not found`,
          "786373a1-ecd1-4dd8-912b-865d4d262d60",
          { request },
          error,
        );

        throw error;
      }

      const route = endpoint.routes.find((endpointRoute) => endpointRoute.method === request.method);

      if (typeof route === "undefined") {
        const error = new MethodNotAllowedError(
          `The Endpoint "${endpoint.path}" does not support the Http Request Method "${request.method}".`,
        );

        this.logger.error(
          `[${this.constructor.name}] The Endpoint "${endpoint.path}" does not support the Http Request Method "${request.method}"`,
          "8d47604a-a586-4b71-9ce6-c13cf7dda9df",
          { request },
          error,
        );

        throw error;
      }

      const response = await route.handler(request);

      this.logger.debug(`[${this.constructor.name}] Completed handle()`, "c00d61ca-40c0-4cff-a154-df45a620ea63", {
        request,
        response,
      });

      return response;
    } catch (error: unknown) {
      const identityProviderError = asIdentityProviderError(error);

      const response = new HttpResponse()
        .setHeaders(identityProviderError.headers)
        .setStatus(identityProviderError.status)
        .json(identityProviderError.toJSON());

      this.logger.debug(`[${this.constructor.name}] Failed handle()`, "efc1815b-fcdc-4046-8e26-986054e4353e", {
        request,
        response,
      });

      return response;
    }
  }
}
