import { asIdentityProviderError } from "../utils/as-identity-provider-error/as-identity-provider-error.ts";
import type { FailedValidationResult, SuccessfulValidationResult, ValidationResult } from "./validation-result.type.ts";

/**
 * The Validator class acts as the base for the Http Request Validators of the Identity Provider.
 *
 * Every Endpoint needs to have a Context containing the data resulting from the parsing of its Parameters, and it also
 * allows additional entities to be attached in order to proceed with the flow of the Endpoint.
 */
export abstract class Validator<TContext> {
  /**
   * Validates the Http Request and returns the Validation Result.
   *
   * @param request Http Request.
   * @returns Validation Result.
   */
  public abstract validate(request: TContext): Promise<ValidationResult<TContext>>;

  /**
   * Creates and returns a Failed Validation Result.
   *
   * @param error Thrown Error.
   * @returns Failed Validation Result.
   */
  protected createFailedValidationResult(error: unknown): FailedValidationResult {
    return { error: asIdentityProviderError(error), isValid: false };
  }

  /**
   * Creates and returns a Successful Validation Result.
   *
   * @param context Request Context to be returned.
   * @returns Successful Validation Result.
   */
  protected createSuccessfulValidationResult(context: TContext): SuccessfulValidationResult<TContext> {
    return { context, isValid: true };
  }
}
