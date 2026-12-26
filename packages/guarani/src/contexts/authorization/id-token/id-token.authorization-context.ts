import type { IdTokenAuthorizationRequest } from "../../../requests/authorization/id-token/id-token.authorization-request.ts";
import type { AuthorizationContext } from "../authorization-context.ts";

/**
 * Parameters of the **ID Token** Authorization Context.
 */
export type IdTokenAuthorizationContext = AuthorizationContext<IdTokenAuthorizationRequest>;
