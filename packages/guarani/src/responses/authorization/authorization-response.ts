import type { ParsedUrlQueryInput } from "node:querystring";

/**
 * Parameters of the Authorization Response.
 */
export interface AuthorizationResponse extends ParsedUrlQueryInput {
  /**
   * State of the Client prior to the Authorization Request.
   */
  state?: string;
}
