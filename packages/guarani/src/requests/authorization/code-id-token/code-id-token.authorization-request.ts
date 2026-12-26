import type { PKCEName } from "../../../pkces/pkce-name.type.ts";
import type { AuthorizationRequest } from "../authorization-request.ts";

/**
 * Parameters of the **Code & ID Token** Authorization Request.
 */
export interface CodeIdTokenAuthorizationRequest extends AuthorizationRequest<"code id_token"> {
  /**
   * PKCE Code Challenge.
   */
  readonly code_challenge: string;

  /**
   * PKCE Code Challenge Method.
   */
  readonly code_challenge_method?: PKCEName;
}
