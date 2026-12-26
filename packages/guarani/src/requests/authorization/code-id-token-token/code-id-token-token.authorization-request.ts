import type { PKCEName } from "../../../pkces/pkce-name.type.ts";
import type { AuthorizationRequest } from "../authorization-request.ts";

/**
 * Parameters of the **Code & ID Token & Token** Authorization Request.
 */
export interface CodeIdTokenTokenAuthorizationRequest extends AuthorizationRequest<"code id_token token"> {
  /**
   * PKCE Code Challenge.
   */
  readonly code_challenge: string;

  /**
   * PKCE Code Challenge Method.
   */
  readonly code_challenge_method?: PKCEName;
}
