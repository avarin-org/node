import type { AccessToken } from "../../entities/access-token.ts";
import type { Client } from "../../entities/client.ts";
import type { Login } from "../../entities/login.ts";
import type { RefreshToken } from "../../entities/refresh-token.ts";
import type { User } from "../../entities/user.ts";

/**
 * Definition of the Access Token Repository.
 */
export interface AccessTokenRepository {
  /**
   * Creates an Access Token for authorized use by the Client.
   *
   * @param scopes Scopes granted to the Client.
   * @param client Client requesting Authorization.
   * @param user User that granted Authorization.
   * @param login Login of the User that granted Authorization.
   * @param refreshToken Refresh Token associated to the Access Token.
   * @returns Created Access Token.
   */
  create: (
    scopes: string[],
    client: Client,
    user: User | null,
    login: Login | null,
    refreshToken: RefreshToken | null,
  ) => Promise<AccessToken>;
}
