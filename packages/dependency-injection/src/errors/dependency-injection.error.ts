/**
 * Implementation of the Base Dependency Injection Error.
 */
export abstract class DependencyInjectionError extends Error {
  /**
   * Error Name.
   */
  public override readonly name: string = "DependencyInjectionError";

  /**
   * Instantiates a new Dependency Injection Error.
   *
   * @param message Error Message.
   * @param options Error Options
   */
  public constructor(message: string, options?: ErrorOptions) {
    super(message, options);
  }
}
