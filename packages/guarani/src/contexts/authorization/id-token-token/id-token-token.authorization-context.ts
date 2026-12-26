import type { IdTokenTokenAuthorizationRequest } from "../../../requests/authorization/id-token-token/id-token-token.authorization-request.ts";
import type { AuthorizationContext } from "../authorization-context.ts";

/**
 * Parameters of the **ID Token & Token** Authorization Context.
 */
export type IdTokenTokenAuthorizationContext = AuthorizationContext<IdTokenTokenAuthorizationRequest>;
