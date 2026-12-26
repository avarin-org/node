import type { ParsedUrlQueryInput } from "node:querystring";

import type { AccessToken } from "../../entities/access-token.ts";

/**
 * Returns a formatted Token Response based on the provided Access Token.
 *
 * @param accessToken Access Token issued to the Client.
 * @returns Formatted Token Response.
 */
export function createTokenResponse<T extends ParsedUrlQueryInput>(accessToken: AccessToken): T {
  return {
    access_token: accessToken.id,
    expires_in: Math.ceil((accessToken.expiresAt.getTime() - Date.now()) / 1000),
    scope: accessToken.scopes.join(" "),
    token_type: accessToken.type,
  } as unknown as T;
}
