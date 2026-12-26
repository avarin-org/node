import type { TokenAuthorizationRequest } from "../../../requests/authorization/token/token.authorization-request.ts";
import type { AuthorizationContext } from "../authorization-context.ts";

/**
 * Parameters of the **Token** Authorization Context.
 */
export type TokenAuthorizationContext = AuthorizationContext<TokenAuthorizationRequest>;
