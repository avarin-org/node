import type { PKCE } from "../../../pkces/pkce.ts";
import type { CodeAuthorizationRequest } from "../../../requests/authorization/code/code.authorization-request.ts";
import type { AuthorizationContext } from "../authorization-context.ts";

/**
 * Parameters of the **Code** Authorization Context.
 */
export interface CodeAuthorizationContext extends AuthorizationContext<CodeAuthorizationRequest> {
  /**
   * Code Challenge provided by the Client.
   */
  codeChallenge: string;

  /**
   * PKCE Code Challenge Method used to verify the Code Challenge.
   */
  codeChallengeMethod: PKCE;
}
