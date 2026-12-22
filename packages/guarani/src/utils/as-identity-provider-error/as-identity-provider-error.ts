import { IdentityProviderError } from "../../errors/identity-provider.error.ts";
import { ServerErrorError } from "../../errors/server-error/server-error.error.ts";

/**
 * Treats the caught error into a valid Identity Provider Error.
 *
 * @param error Error caught.
 * @returns Treated Identity Provider Error.
 */
export function asIdentityProviderError(error: unknown): IdentityProviderError {
  return error instanceof IdentityProviderError
    ? error
    : new ServerErrorError("An unexpected error occurred.", { cause: error, fatal: true });
}
