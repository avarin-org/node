import type { IdentityProviderErrorOptions } from "../identity-provider.error.options.ts";
import { IdentityProviderError } from "../identity-provider.error.ts";

/**
 * Raised when the Identity Provider does not support the requested Response Type.
 */
export class UnsupportedResponseTypeError extends IdentityProviderError {
  /**
   * Error Name.
   */
  public override readonly name: string = "UnsupportedResponseTypeError";

  /**
   * Instantiates a new Unsupported Response Type Error.
   *
   * @param description Error Description.
   * @param options Error Options.
   * @throws {TypeError} One of the provided arguments is invalid.
   */
  public constructor(description: string, options?: IdentityProviderErrorOptions) {
    super("unsupported_response_type", description, options);
  }
}
