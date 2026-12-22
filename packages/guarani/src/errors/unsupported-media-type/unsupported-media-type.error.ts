import { HttpResponseStatus } from "../../http/response/http-response-status.enum.ts";
import type { IdentityProviderErrorOptions } from "../identity-provider.error.options.ts";
import { IdentityProviderError } from "../identity-provider.error.ts";

/**
 * Raised when the Identity Provider Request is invalid, contains invalid parameters or is otherwise malformed.
 */
export class UnsupportedMediaTypeError extends IdentityProviderError {
  /**
   * Error Name.
   */
  public override readonly name: string = "UnsupportedMediaTypeError";

  /**
   * Http Response Status Code.
   */
  public override readonly status: HttpResponseStatus = HttpResponseStatus.UnsupportedMediaType;

  /**
   * Instantiates a new Invalid Request Error.
   *
   * @param description Error Description.
   * @param options Error Options.
   * @throws {TypeError} One of the provided arguments is invalid.
   */
  public constructor(description: string, options?: IdentityProviderErrorOptions) {
    super("unsupported_media_type", description, options);
  }
}
