import type { AuthorizationRequest } from "../authorization-request.ts";

/**
 * Parameters of the **Token** Authorization Request.
 */
export type TokenAuthorizationRequest = AuthorizationRequest<"token">;
