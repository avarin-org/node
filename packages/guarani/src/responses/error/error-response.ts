import type { ParsedUrlQueryInput } from "node:querystring";

/**
 * Parameters of the Error Response.
 */
export interface ErrorResponse extends ParsedUrlQueryInput {
  /**
   * Error Code.
   */
  readonly error: string;

  /**
   * Description of the Error.
   */
  readonly error_description: string;
}
