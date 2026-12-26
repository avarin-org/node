import type { UserinfoClaimsParameters } from "../../claims/userinfo/userinfo.claims.parameters.ts";
import type { User } from "../../entities/user.ts";

/**
 * Definition of the User Repository.
 */
export interface UserRepository {
  /**
   * Retrieves the claims of the provided User based on the provided Scopes.
   *
   * @param user User to have its information gathered.
   * @param scopes Scopes requested by the Client.
   * @returns Claims about the provided User.
   */
  getUserinfo: (user: User, scopes: string[]) => Promise<UserinfoClaimsParameters>;
}
