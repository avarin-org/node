import type { AccessTokenType } from "../types/access-token-type.type.ts";
import type { Client } from "./client.ts";
import type { Login } from "./login.ts";
import type { RefreshToken } from "./refresh-token.ts";
import type { User } from "./user.ts";

/**
 * Identity Provider Access Token Entity.
 */
export interface AccessToken {
  /**
   * Access Token Identifier.
   */
  readonly id: string;

  /**
   * Access Token Type.
   */
  readonly type: AccessTokenType;

  /**
   * Scopes granted to the Client.
   */
  readonly scopes: string[];

  /**
   * Access Token Creation Date.
   */
  readonly createdAt: Date;

  /**
   * Access Token Expiration Date.
   */
  readonly expiresAt: Date;

  /**
   * Access Token Revocation Date.
   */
  revokedAt: Date | null;

  /**
   * Date when the Access Token will become valid.
   */
  readonly validAfter: Date;

  /**
   * Client that requested the Access Token.
   */
  readonly client: Client | null;

  /**
   * User that granted the Access Token to the Client.
   */
  readonly user: User | null;

  /**
   * Login of the User that granted the Access Token to the Client.
   */
  readonly login: Login | null;

  /**
   * Refresh Token associated to the Access Token.
   */
  readonly refreshToken: RefreshToken | null;
}
