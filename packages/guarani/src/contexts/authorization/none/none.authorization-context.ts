import type { NoneAuthorizationRequest } from "../../../requests/authorization/none/none.authorization-request.ts";
import type { AuthorizationContext } from "../authorization-context.ts";

/**
 * Parameters of the **None** Authorization Context.
 */
export type NoneAuthorizationContext = AuthorizationContext<NoneAuthorizationRequest>;
