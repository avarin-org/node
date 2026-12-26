import type { IdentityProviderErrorOptions } from "../identity-provider.error.options.ts";
import { IdentityProviderError } from "../identity-provider.error.ts";

/**
 * Raised when the requested Scope is invalid.
 */
export class InvalidScopeError extends IdentityProviderError {
  /**
   * Error Name.
   */
  public override readonly name: string = "InvalidScopeError";

  /**
   * Instantiates a new Invalid Scope Error.
   *
   * @param description Error Description.
   * @param options Error Options.
   * @throws {TypeError} One of the provided arguments is invalid.
   */
  public constructor(description: string, options?: IdentityProviderErrorOptions) {
    super("invalid_scope", description, options);
  }
}
