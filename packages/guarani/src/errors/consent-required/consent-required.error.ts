import { HttpResponseStatus } from "../../http/response/http-response-status.enum.ts";
import type { IdentityProviderErrorOptions } from "../identity-provider.error.options.ts";
import { IdentityProviderError } from "../identity-provider.error.ts";

/**
 * Raised when the Identity Provider needs to obtain Consent from the User before proceeding.
 */
export class ConsentRequiredError extends IdentityProviderError {
  /**
   * Error Name.
   */
  public override readonly name: string = "ConsentRequiredError";

  /**
   * Http Response Status Code.
   */
  public override readonly status: HttpResponseStatus = HttpResponseStatus.Forbidden;

  /**
   * Instantiates a new Consent Required Error.
   *
   * @param description Error Description.
   * @param options Error Options.
   * @throws {TypeError} One of the provided arguments is invalid.
   */
  public constructor(description: string, options?: IdentityProviderErrorOptions) {
    super("consent_required", description, options);
  }
}
