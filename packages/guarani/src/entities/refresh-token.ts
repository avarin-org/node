import type { AccessToken } from "./access-token.ts";
import type { Client } from "./client.ts";
import type { Login } from "./login.ts";
import type { User } from "./user.ts";

/**
 * Identity Provider Refresh Token Entity.
 */
export interface RefreshToken {
  /**
   * Refresh Token Identifier.
   */
  readonly id: string;

  /**
   * Scopes granted to the Client.
   */
  readonly scopes: string[];

  /**
   * Refresh Token Creation Date.
   */
  readonly createdAt: Date;

  /**
   * Refresh Token Expiration Date.
   */
  readonly expiresAt: Date;

  /**
   * Refresh Token Revocation Date.
   */
  revokedAt: Date | null;

  /**
   * Date when the Refresh Token will become valid.
   */
  readonly validAfter: Date;

  /**
   * Client that requested the Refresh Token.
   */
  readonly client: Client;

  /**
   * User that granted the Refresh Token to the Client.
   */
  readonly user: User;

  /**
   * Login of the User that granted the Refresh Token to the Client.
   */
  readonly login: Login | null;

  /**
   * Access Tokens associated to the Refresh Token.
   */
  readonly accessTokens: AccessToken[];
}
