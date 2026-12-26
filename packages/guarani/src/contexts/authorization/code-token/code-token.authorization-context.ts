import type { PKCE } from "../../../pkces/pkce.ts";
import type { CodeTokenAuthorizationRequest } from "../../../requests/authorization/code-token/code-token.authorization-request.ts";
import type { AuthorizationContext } from "../authorization-context.ts";

/**
 * Parameters of the **Code & Token** Authorization Context.
 */
export interface CodeTokenAuthorizationContext extends AuthorizationContext<CodeTokenAuthorizationRequest> {
  /**
   * Code Challenge provided by the Client.
   */
  codeChallenge: string;

  /**
   * PKCE Code Challenge Method used to verify the Code Challenge.
   */
  codeChallengeMethod: PKCE;
}
