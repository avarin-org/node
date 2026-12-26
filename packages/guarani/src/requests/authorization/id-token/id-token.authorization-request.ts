import type { AuthorizationRequest } from "../authorization-request.ts";

/**
 * Parameters of the **ID Token** Authorization Request.
 */
export type IdTokenAuthorizationRequest = AuthorizationRequest<"id_token">;
