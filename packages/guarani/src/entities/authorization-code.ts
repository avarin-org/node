import type { AuthorizationRequest } from "../requests/authorization/authorization-request.ts";
import type { Consent } from "./consent.ts";
import type { Login } from "./login.ts";

/**
 * Identity Provider Authorization Code Entity.
 */
export interface AuthorizationCode {
  /**
   * Authorization Code Identifier.
   */
  readonly id: string;

  /**
   * Authorization Request Parameters.
   */
  readonly parameters: AuthorizationRequest;

  /**
   * Authorization Code Creation Date.
   */
  readonly createdAt: Date;

  /**
   * Authorization Code Expiration Date.
   */
  readonly expiresAt: Date;

  /**
   * Authorization Code Revocation Date.
   */
  revokedAt: Date | null;

  /**
   * Date when the Authorization Code will become valid.
   */
  readonly validAfter: Date;

  /**
   * Login with the Authentication information of the User.
   */
  readonly login: Login;

  /**
   * Consent with the scopes granted by the User.
   */
  readonly consent: Consent;
}
