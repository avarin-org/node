import type { AuthorizationResponse } from "../authorization-response.ts";

/**
 * Parameters of the **Code** Authorization Response.
 */
export interface CodeAuthorizationResponse extends AuthorizationResponse {
  /**
   * Authorization Code Identifier issued to the Client.
   */
  code: string;
}
