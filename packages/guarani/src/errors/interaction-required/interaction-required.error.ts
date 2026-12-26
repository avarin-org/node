import { HttpResponseStatus } from "../../http/response/http-response-status.enum.ts";
import type { IdentityProviderErrorOptions } from "../identity-provider.error.options.ts";
import { IdentityProviderError } from "../identity-provider.error.ts";

/**
 * Raised when the Identity Provider needs an Interaction from the User before proceeding.
 */
export class InteractionRequiredError extends IdentityProviderError {
  /**
   * Error Name.
   */
  public override readonly name: string = "InteractionRequiredError";

  /**
   * Http Response Status Code.
   */
  public override readonly status: HttpResponseStatus = HttpResponseStatus.Unauthorized;

  /**
   * Instantiates a new Interaction Required Error.
   *
   * @param description Error Description.
   * @param options Error Options.
   * @throws {TypeError} One of the provided arguments is invalid.
   */
  public constructor(description: string, options?: IdentityProviderErrorOptions) {
    super("interaction_required", description, options);
  }
}
