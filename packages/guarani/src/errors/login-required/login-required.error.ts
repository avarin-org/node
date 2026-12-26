import { HttpResponseStatus } from "../../http/response/http-response-status.enum.ts";
import type { IdentityProviderErrorOptions } from "../identity-provider.error.options.ts";
import { IdentityProviderError } from "../identity-provider.error.ts";

/**
 * Raised when the Identity Provider needs to Authenticate the User before proceeding.
 */
export class LoginRequiredError extends IdentityProviderError {
  /**
   * Error Name.
   */
  public override readonly name: string = "LoginRequiredError";

  /**
   * Http Response Status Code.
   */
  public override readonly status: HttpResponseStatus = HttpResponseStatus.Unauthorized;

  /**
   * Instantiates a new Login Required Error.
   *
   * @param description Error Description.
   * @param options Error Options.
   * @throws {TypeError} One of the provided arguments is invalid.
   */
  public constructor(description: string, options?: IdentityProviderErrorOptions) {
    super("login_required", description, options);
  }
}
