import { HttpResponseStatus } from "../../http/response/http-response-status.enum.ts";
import type { IdentityProviderErrorOptions } from "../identity-provider.error.options.ts";
import { IdentityProviderError } from "../identity-provider.error.ts";

/**
 * Raised when the Client fails to obtain Authorization.
 */
export class AccessDeniedError extends IdentityProviderError {
  /**
   * Error Name.
   */
  public override readonly name: string = "AccessDeniedError";

  /**
   * Http Response Status Code.
   */
  public override readonly status: HttpResponseStatus = HttpResponseStatus.Forbidden;

  /**
   * Instantiates a new Access Denied Error.
   *
   * @param description Error Description.
   * @param options Error Options.
   * @throws {TypeError} One of the provided arguments is invalid.
   */
  public constructor(description: string, options?: IdentityProviderErrorOptions) {
    super("access_denied", description, options);
  }
}
