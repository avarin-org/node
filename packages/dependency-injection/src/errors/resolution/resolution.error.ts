import { DependencyInjectionError } from "../dependency-injection.error.ts";

/**
 * Raised when failing to resolve an Injectable Token.
 */
export class ResolutionError extends DependencyInjectionError {
  /**
   * Error Name.
   */
  public override readonly name: string = "ResolutionError";

  /**
   * Instantiates a new Resolution Error.
   *
   * @param message Error Message.
   * @param options Error Options
   */
  public constructor(message: string, options?: ErrorOptions) {
    super(message, options);
  }
}
