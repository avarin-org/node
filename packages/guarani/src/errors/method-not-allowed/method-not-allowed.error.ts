import { HttpResponseStatus } from "../../http/response/http-response-status.enum.ts";
import type { IdentityProviderErrorOptions } from "../identity-provider.error.options.ts";
import { IdentityProviderError } from "../identity-provider.error.ts";

/**
 * Raised when the requested Endpoint exists in the Identity Provider but does not support the requested Http Request
 * Method.
 */
export class MethodNotAllowedError extends IdentityProviderError {
  /**
   * Error Name.
   */
  public override readonly name: string = "MethodNotAllowedError";

  /**
   * Http Response Status Code.
   */
  public override readonly status: HttpResponseStatus = HttpResponseStatus.MethodNotAllowed;

  /**
   * Instantiates a new Method Not Allowed Error.
   *
   * @param description Error Description.
   * @param options Error Options.
   * @throws {TypeError} One of the provided arguments is invalid.
   */
  public constructor(description: string, options?: IdentityProviderErrorOptions) {
    super("method_not_allowed", description, options);
  }
}
