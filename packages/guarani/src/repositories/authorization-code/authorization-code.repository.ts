import type { AuthorizationCode } from "../../entities/authorization-code.ts";
import type { Consent } from "../../entities/consent.ts";
import type { Login } from "../../entities/login.ts";
import type { AuthorizationRequest } from "../../requests/authorization/authorization-request.ts";

/**
 * Definition of the Authorization Code Repository.
 */
export interface AuthorizationCodeRepository {
  /**
   * Creates an Authorization Code to be exchanged by the Client at the Token Endpoint for an Access Token.
   *
   * @param parameters Parameters of the Authorization Request.
   * @param login Login with the Authentication information of the User.
   * @param consent Consent with the Scopes granted by the User.
   * @returns Created Authorization Code.
   */
  create: (parameters: AuthorizationRequest, login: Login, consent: Consent) => Promise<AuthorizationCode>;
}
