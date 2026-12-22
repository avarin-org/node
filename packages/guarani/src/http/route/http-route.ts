import type { HttpRequestMethod } from "../request/http-request-method.enum.ts";
import type { HttpRouteHandler } from "./http-route.handler.ts";

/**
 * Http Route of the Identity Provider.
 */
export interface HttpRoute {
  /**
   * Http Request Method of the Route.
   */
  readonly method: HttpRequestMethod;

  /**
   * Handler of the Route.
   */
  readonly handler: HttpRouteHandler;
}
