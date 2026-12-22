import { HttpResponseStatus } from "../../http/response/http-response-status.enum.ts";
import type { IdentityProviderErrorOptions } from "../identity-provider.error.options.ts";
import { IdentityProviderError } from "../identity-provider.error.ts";

/**
 * Raised when the requested Endpoint does not exist in the Identity Provider.
 */
export class NotFoundError extends IdentityProviderError {
  /**
   * Error Name.
   */
  public override readonly name: string = "NotFoundError";

  /**
   * Http Response Status Code.
   */
  public override readonly status: HttpResponseStatus = HttpResponseStatus.NotFound;

  /**
   * Instantiates a new Not Found Error.
   *
   * @param description Error Description.
   * @param options Error Options.
   * @throws {TypeError} One of the provided arguments is invalid.
   */
  public constructor(description: string, options?: IdentityProviderErrorOptions) {
    super("not_found", description, options);
  }
}
