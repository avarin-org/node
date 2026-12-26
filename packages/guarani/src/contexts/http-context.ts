import type { HttpRequest } from "../http/request/http-request.ts";

/**
 * Parameters of the Http Context.
 */
export interface HttpContext {
  /**
   * Http Request.
   */
  request: HttpRequest;
}
