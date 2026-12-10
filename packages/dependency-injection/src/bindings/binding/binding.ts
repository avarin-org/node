import type { Provider } from "../../providers/provider.ts";
import type { InjectableToken } from "../../tokens/injectable-token/injectable-token.ts";
import { Lifecycle } from "../lifecycle/lifecycle.enum.ts";

/**
 * Binding representing the relationship between a Token and a Provider.
 */
export class Binding<T = unknown> {
  /**
   * Injectable Token of the dependency.
   */
  public readonly token: InjectableToken<T>;

  /**
   * Provider containing the method used to resolve the dependency.
   */
  public provider: Provider<T> = Object.create(null) as Provider<T>;

  /**
   * Resolution scope of the dependency.
   */
  public lifecycle: Lifecycle = Lifecycle.Singleton;

  /**
   * Resolved Singleton instance of the Token.
   */
  public singleton?: T;

  /**
   * Instantiates a new Binding of the Dependency Injection Container.
   *
   * @param token Injectable Token of the dependency.
   */
  public constructor(token: InjectableToken<T>) {
    this.token = token;
  }
}
