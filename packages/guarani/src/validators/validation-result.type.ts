import type { IdentityProviderError } from "../errors/identity-provider.error.ts";

/**
 * Definition of the Failed Validation Result.
 */
export interface FailedValidationResult {
  /**
   * Indicates that the Validation was unsuccessful.
   */
  readonly isValid: false;

  /**
   * Identity Provider Error indicating the reason of the failure.
   */
  readonly error: IdentityProviderError;
}

/**
 * Definition of the Successful Validation Result.
 */
export interface SuccessfulValidationResult<TContext> {
  /**
   * Indicates that the Validation was successful.
   */
  readonly isValid: true;

  /**
   * Validated Request Context.
   */
  readonly context: TContext;
}

/**
 * Definition of the Validation Result.
 */
export type ValidationResult<TContext> = FailedValidationResult | SuccessfulValidationResult<TContext>;
