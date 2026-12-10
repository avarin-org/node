import type { InjectableToken } from "../../tokens/injectable-token/injectable-token.ts";
import { DependencyInjectionError } from "../dependency-injection.error.ts";

/**
 * Raised when a Token is not registered at the Dependency Injection Container.
 */
export class TokenNotRegisteredError<T> extends DependencyInjectionError {
  /**
   * Error Name.
   */
  public override readonly name: string = "TokenNotRegisteredError";

  /**
   * Instantiates a new Token Not Registered Error.
   *
   * @param token Token not registered in the Dependency Injection Container.
   */
  public constructor(token: InjectableToken<T>, options?: ErrorOptions) {
    const tokenName = typeof token === "function" ? token.name : String(token);
    const message = `The Token "${tokenName}" is not registered.`;

    super(message, options);
  }
}
