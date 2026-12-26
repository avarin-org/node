import type { AuthorizationRequest } from "../authorization-request.ts";

/**
 * Parameters of the **ID Token & Token** Authorization Request.
 */
export type IdTokenTokenAuthorizationRequest = AuthorizationRequest<"id_token token">;
