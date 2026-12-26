import type { AccessToken } from "../../entities/access-token.ts";
import type { AuthorizationCode } from "../../entities/authorization-code.ts";

/**
 * Options for the Generate ID Token functionality.
 */
export interface GenerateIdTokenOptions {
  /**
   * Nonce provided by the Client.
   */
  readonly nonce?: string;

  /**
   * Max Age requested by the Client.
   */
  readonly maxAge?: number;

  /**
   * Access Token issued to the Client.
   */
  readonly accessToken?: AccessToken;

  /**
   * Authorization Code issued to the Client.
   */
  readonly authorizationCode?: AuthorizationCode;
}
