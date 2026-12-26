import { HttpResponseStatus } from "../../http/response/http-response-status.enum.ts";
import type { IdentityProviderErrorOptions } from "../identity-provider.error.options.ts";
import { IdentityProviderError } from "../identity-provider.error.ts";

/**
 * Raised when the Client is invalid or fails to authenticate.
 */
export class InvalidClientError extends IdentityProviderError {
  /**
   * Error Name.
   */
  public override readonly name: string = "InvalidClientError";

  /**
   * Http Response Status Code.
   */
  public override readonly status: HttpResponseStatus = HttpResponseStatus.Unauthorized;

  /**
   * Instantiates a new Invalid Client Error.
   *
   * @param description Error Description.
   * @param options Error Options.
   * @throws {TypeError} One of the provided arguments is invalid.
   */
  public constructor(description: string, options?: IdentityProviderErrorOptions) {
    super("invalid_client", description, options);
  }
}
