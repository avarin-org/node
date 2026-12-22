import type { HttpRequest } from "../request/http-request.ts";
import type { HttpResponse } from "../response/http-response.ts";

/**
 * Handler of an Http Route.
 */
export type HttpRouteHandler = (request: HttpRequest) => Promise<HttpResponse>;
