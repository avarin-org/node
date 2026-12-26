import type { PKCE } from "../../../pkces/pkce.ts";
import type { CodeIdTokenTokenAuthorizationRequest } from "../../../requests/authorization/code-id-token-token/code-id-token-token.authorization-request.ts";
import type { AuthorizationContext } from "../authorization-context.ts";

/**
 * Parameters of the **Code & ID Token & Token** Authorization Context.
 */
export interface CodeIdTokenTokenAuthorizationContext extends AuthorizationContext<CodeIdTokenTokenAuthorizationRequest> {
  /**
   * Code Challenge provided by the Client.
   */
  codeChallenge: string;

  /**
   * PKCE Code Challenge Method used to verify the Code Challenge.
   */
  codeChallengeMethod: PKCE;
}
