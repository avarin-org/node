import type { IdentityProviderErrorOptions } from "../identity-provider.error.options.ts";
import { IdentityProviderError } from "../identity-provider.error.ts";

/**
 * Raised when the Identity Provider Request is invalid, contains invalid parameters or is otherwise malformed.
 */
export class InvalidRequestError extends IdentityProviderError {
  /**
   * Error Name.
   */
  public override readonly name: string = "InvalidRequestError";

  /**
   * Instantiates a new Invalid Request Error.
   *
   * @param description Error Description.
   * @param options Error Options.
   * @throws {TypeError} One of the provided arguments is invalid.
   */
  public constructor(description: string, options?: IdentityProviderErrorOptions) {
    super("invalid_request", description, options);
  }
}
