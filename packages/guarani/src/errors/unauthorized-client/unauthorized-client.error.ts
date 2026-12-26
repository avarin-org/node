import { HttpResponseStatus } from "../../http/response/http-response-status.enum.ts";
import type { IdentityProviderErrorOptions } from "../identity-provider.error.options.ts";
import { IdentityProviderError } from "../identity-provider.error.ts";

/**
 * Raised when the Client is not authorized to use the requested Grant.
 */
export class UnauthorizedClientError extends IdentityProviderError {
  /**
   * Error Name.
   */
  public override readonly name: string = "UnauthorizedClientError";

  /**
   * Http Response Status Code.
   */
  public override readonly status: HttpResponseStatus = HttpResponseStatus.Forbidden;

  /**
   * Instantiates a new Unauthorized Client Error.
   *
   * @param description Error Description.
   * @param options Error Options.
   * @throws {TypeError} One of the provided arguments is invalid.
   */
  public constructor(description: string, options?: IdentityProviderErrorOptions) {
    super("unauthorized_client", description, options);
  }
}
