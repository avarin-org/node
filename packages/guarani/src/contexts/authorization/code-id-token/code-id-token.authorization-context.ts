import type { PKCE } from "../../../pkces/pkce.ts";
import type { CodeIdTokenAuthorizationRequest } from "../../../requests/authorization/code-id-token/code-id-token.authorization-request.ts";
import type { AuthorizationContext } from "../authorization-context.ts";

/**
 * Parameters of the **Code & ID Token** Authorization Context.
 */
export interface CodeIdTokenAuthorizationContext extends AuthorizationContext<CodeIdTokenAuthorizationRequest> {
  /**
   * Code Challenge provided by the Client.
   */
  codeChallenge: string;

  /**
   * PKCE Code Challenge Method used to verify the Code Challenge.
   */
  codeChallengeMethod: PKCE;
}
