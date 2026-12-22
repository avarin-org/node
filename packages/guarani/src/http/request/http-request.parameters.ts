import type { Buffer } from "node:buffer";
import type { IncomingHttpHeaders } from "node:http";
import type { URL } from "node:url";

import type { HttpRequestMethod } from "./http-request-method.enum.ts";

/**
 * Parameters of the Http Request.
 */
export interface HttpRequestParameters {
  /**
   * Http Request Method.
   */
  readonly method: HttpRequestMethod;

  /**
   * Http Request URL.
   */
  readonly url: URL;

  /**
   * Http Request Headers.
   */
  readonly headers: IncomingHttpHeaders;

  /**
   * Http Request Cookies.
   */
  readonly cookies: NodeJS.Dict<unknown>;

  /**
   * Http Request Body.
   */
  readonly body: Buffer;
}
